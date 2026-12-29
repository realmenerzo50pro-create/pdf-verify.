package com.pdfverify

import android.content.Context
import com.tom_roush.pdfbox.pdmodel.PDDocument
import com.tom_roush.pdfbox.pdmodel.PDPageContentStream
import com.tom_roush.pdfbox.pdmodel.font.PDType1Font
import org.bouncycastle.asn1.x509.AccessDescription
import org.bouncycastle.asn1.x509.AuthorityInformationAccess
import org.bouncycastle.asn1.x509.GeneralName
import org.bouncycastle.cert.X509CertificateHolder
import org.bouncycastle.cert.jcajce.JcaX509ExtensionUtils
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter
import org.bouncycastle.cms.CMSProcessableByteArray
import org.bouncycastle.cms.CMSSignedData
import org.bouncycastle.cms.jcajce.JcaSimpleSignerInfoVerifierBuilder
import org.bouncycastle.jce.provider.BouncyCastleProvider
import java.io.ByteArrayOutputStream
import java.io.File
import java.net.URL
import java.security.MessageDigest
import java.security.cert.*
import java.text.SimpleDateFormat
import java.util.*

data class Signer(val name: String, val date: String, val revocationOk: Boolean)

object Verifier {
    private val bc = BouncyCastleProvider()
    private val rootErrors = ArrayList<String>()
    private const val BASE = "https://cca.gov.in/cca/sites/default/files/files/"

    // Official CCA India root certificates, downloaded once over HTTPS
    private fun roots(ctx: Context): Set<TrustAnchor> {
        val factory = CertificateFactory.getInstance("X.509", bc)
        rootErrors.clear()
        val set = listOf("CCAIndia2022.cer", "CCAIndia2022SPL.cer", "CCAIndia2014.cer", "CCAIndia2015.cer")
            .mapNotNull { n ->
                runCatching {
                    val f = File(ctx.filesDir, n)
                    val bytes = runCatching { ctx.assets.open(n).use { it.readBytes() } }.getOrNull() ?: if (f.exists()) f.readBytes() else URL(BASE + n).openConnection().run {
                        connectTimeout = 15000; readTimeout = 15000
                        getInputStream().use { it.readBytes() }
                    }
                    val cert = factory.generateCertificate((if ("MII" in String(bytes).take(10)) java.util.Base64.getMimeDecoder().decode(bytes) else bytes).inputStream()) as X509Certificate
                    f.writeBytes(bytes)
                    TrustAnchor(cert, null)
                }.onFailure { rootErrors.add("$n: ${it.javaClass.simpleName} ${it.message}") }.getOrNull()
            }.toSet()
        require(set.isNotEmpty()) { "Could not download CCA India certificates. Check internet." }
        return set
    }

    /** Throws unless every signature is intact and chains to a CCA India root. */
    fun verify(ctx: Context, pdf: ByteArray): List<Signer> {
        val anchors = roots(ctx)
        PDDocument.load(pdf).use { doc ->
            val sigs = doc.signatureDictionaries
            require(sigs.isNotEmpty()) { "No digital signature found. Use the original PDF, not a scan or print." }
            require(sigs.any { s -> s.byteRange.let { it[2] + it[3] == pdf.size } }) { "File was changed after signing." }
            return sigs.map { sig ->
                val r = sig.byteRange
                require(r.size == 4 && r[0] == 0 && r[1] > 0 && r[2] > r[1] + 1 && r[3] >= 0 &&
                    r[2].toLong() + r[3] <= pdf.size &&
                    pdf[r[1]] == '<'.code.toByte() && pdf[r[2] - 1] == '>'.code.toByte() &&
                    (r[1] + 1 until r[2] - 1).all { Character.digit(pdf[it].toInt().toChar(), 16) >= 0 || pdf[it] <= 32 }
                ) { "Invalid signature range." }
                val signed = sig.getSignedContent(pdf)
                val contents = sig.getContents(pdf)
                val cms = when (sig.subFilter) {
                    "adbe.pkcs7.detached", "ETSI.CAdES.detached" ->
                        CMSSignedData(CMSProcessableByteArray(signed), contents)
                    "adbe.pkcs7.sha1" -> CMSSignedData(contents).also {
                        val inner = it.signedContent?.content as? ByteArray
                        require(MessageDigest.isEqual(inner, MessageDigest.getInstance("SHA-1").digest(signed))) {
                            "Document was modified."
                        }
                    }
                    else -> error("Unsupported signature type.")
                }
                val info = cms.signerInformation()
                @Suppress("UNCHECKED_CAST")
                val holder = cms.certificates.getMatches(info.sid as org.bouncycastle.util.Selector<X509CertificateHolder>).first()
                require(info.verify(JcaSimpleSignerInfoVerifierBuilder().setProvider(bc).build(holder))) {
                    "Signature does not match. Document was modified."
                }
                val converter = JcaX509CertificateConverter().setProvider(bc)
                val all = cms.certificates.getMatches(null).map { converter.getCertificate(it) }
                val date = sig.signDate?.time ?: Date()
                val revocationOk = checkChain(converter.getCertificate(holder), withIssuers(all), anchors, date)
                val cn = Regex("CN=([^,]+)").find(converter.getCertificate(holder).subjectX500Principal.name)
                Signer(cn?.groupValues?.get(1) ?: sig.name ?: "Unknown",
                    SimpleDateFormat("yyyy.MM.dd HH:mm:ss z", Locale.US).format(date), revocationOk)
            }
        }
    }

    // Many PDFs carry only the signer's certificate. Fetch the missing issuers from the
    // address written inside each certificate. They are still trusted only under a CCA root.
    private fun withIssuers(start: List<X509Certificate>): List<X509Certificate> {
        val all = LinkedHashSet(start)
        val queue = ArrayList(start)
        var i = 0
        while (i < queue.size && i < 10) {
            for (url in issuerUrls(queue[i++])) runCatching {
                val c = URL(url).openConnection()
                c.connectTimeout = 15000
                c.readTimeout = 15000
                val bytes = c.getInputStream().use { it.readBytes() }
                CertificateFactory.getInstance("X.509", bc).generateCertificates(bytes.inputStream())
                    .forEach { val x = it as X509Certificate; if (all.add(x)) queue.add(x) }
            }
        }
        return all.toList()
    }

    private fun issuerUrls(cert: X509Certificate): List<String> {
        val raw = cert.getExtensionValue("1.3.6.1.5.5.7.1.1") ?: return emptyList()
        return AuthorityInformationAccess.getInstance(JcaX509ExtensionUtils.parseExtensionValue(raw))
            .accessDescriptions
            .filter { it.accessMethod == AccessDescription.id_ad_caIssuers && it.accessLocation.tagNo == GeneralName.uniformResourceIdentifier }
            .map { it.accessLocation.name.toString() }
    }

    private fun CMSSignedData.signerInformation() = signerInfos.signers.single()

    private fun checkChain(cert: X509Certificate, all: List<X509Certificate>, anchors: Set<TrustAnchor>, at: Date): Boolean {
        try {
            val params = PKIXBuilderParameters(anchors, X509CertSelector().apply { certificate = cert })
            params.addCertStore(CertStore.getInstance("Collection", CollectionCertStoreParameters(all), bc))
            params.isRevocationEnabled = false
            params.date = at
            val path = CertPathBuilder.getInstance("PKIX", bc).build(params).certPath
            val validator = CertPathValidator.getInstance("PKIX")
            val checker = validator.revocationChecker as PKIXRevocationChecker
            checker.options = EnumSet.of(PKIXRevocationChecker.Option.SOFT_FAIL)
            params.addCertPathChecker(checker)
            params.isRevocationEnabled = true
            return try {
                validator.validate(path, params)
                true
            } catch (e: CertPathValidatorException) {
                // A revoked certificate always fails. Other errors here mean the online
                // check could not run (the chain itself was already validated above).
                if (e.reason == CertPathValidatorException.BasicReason.REVOKED ||
                    e.cause is CertificateRevokedException) throw e
                false
            }
        } catch (e: Exception) {
            error("Signer certificate is not trusted: ${e.message}\n\nIssuer: ${cert.issuerX500Principal.name}\nRoots loaded: ${anchors.size}/4\nCertificates found: ${all.size}\n${rootErrors.joinToString("\n")}\n[v5]")
        }
    }

    /** Makes a copy with the green tick. Called only after verify() succeeded. */
    fun stamp(pdf: ByteArray, signers: List<Signer>): ByteArray = PDDocument.load(pdf).use { doc ->
        doc.isAllSecurityToBeRemoved = true
        val fields = doc.signatureFields.filter { it.signature != null }
        var index = 0
        for (field in fields) for (widget in field.widgets) {
            val box = widget.rectangle ?: continue
            val page = doc.pages.firstOrNull { p -> p.annotations.any { it.cosObject == widget.cosObject } } ?: continue
            if (box.width < 20 || box.height < 10) continue
            val signer = signers[minOf(index++, signers.lastIndex)]
            page.annotations = page.annotations.filter { it.cosObject != widget.cosObject }
            PDPageContentStream(doc, page, PDPageContentStream.AppendMode.APPEND, true, true).use { c ->
                val x = box.lowerLeftX; val y = box.lowerLeftY; val w = box.width; val h = box.height
                c.setStrokingColor(0, 170, 60)
                c.setLineWidth(h / 9)
                c.moveTo(x + w * .55f, y + h * .4f)
                c.lineTo(x + w * .68f, y + h * .15f)
                c.lineTo(x + w * .92f, y + h * .85f)
                c.stroke()
                val lines = listOf("Signature valid", "Digitally signed by ${signer.name}",
                    "Date: ${signer.date}", if (signer.revocationOk) "Checked with PDF Verify" else "Revocation not confirmed")
                    .map { s -> s.filter { it.code in 32..126 } }
                val widest = lines.maxOf { PDType1Font.HELVETICA.getStringWidth(it) / 1000 }
                val size = minOf(h / 5, w / widest)
                c.setNonStrokingColor(0, 0, 0)
                lines.forEachIndexed { i, s ->
                    c.beginText()
                    c.setFont(PDType1Font.HELVETICA, size)
                    c.newLineAtOffset(x, y + h - size * 1.2f * (i + 1))
                    c.showText(s)
                    c.endText()
                }
            }
        }
        doc.documentCatalog.acroForm = null
        ByteArrayOutputStream().also { doc.save(it) }.toByteArray()
    }
}
