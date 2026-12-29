package com.pdfverify

import android.app.Activity
import android.app.AlertDialog
import android.content.Intent
import android.graphics.Color
import android.os.Bundle
import android.view.Gravity
import android.widget.*
import com.tom_roush.pdfbox.android.PDFBoxResourceLoader

class MainActivity : Activity() {
    private var output: ByteArray? = null
    private lateinit var button: Button

    override fun onCreate(state: Bundle?) {
        super.onCreate(state)
        PDFBoxResourceLoader.init(applicationContext)
        button = Button(this).apply {
            text = "VERIFY"
            textSize = 22f
            setPadding(100, 50, 100, 50)
            setOnClickListener {
                startActivityForResult(Intent(Intent.ACTION_OPEN_DOCUMENT)
                    .addCategory(Intent.CATEGORY_OPENABLE).setType("application/pdf"), 1)
            }
        }
        window.statusBarColor = Color.BLACK
        window.navigationBarColor = Color.BLACK
        setContentView(LinearLayout(this).apply {
            setBackgroundColor(Color.BLACK)
            gravity = Gravity.CENTER
            addView(button)
        })
    }

    override fun onActivityResult(code: Int, result: Int, data: Intent?) {
        val uri = data?.data ?: return
        if (result != RESULT_OK) return
        if (code == 2) {
            val ok = runCatching { contentResolver.openOutputStream(uri)!!.use { it.write(output!!) } }.isSuccess
            Toast.makeText(this, if (ok) "Saved" else "Save failed, verify again", Toast.LENGTH_LONG).show()
            return
        }
        button.isEnabled = false
        button.text = "Checking…"
        Thread {
            val res = runCatching {
                val pdf = contentResolver.openInputStream(uri)!!.use { it.readBytes() }
                val signers = Verifier.verify(this, pdf)
                signers to Verifier.stamp(pdf, signers)
            }
            runOnUiThread {
                button.isEnabled = true
                button.text = "VERIFY"
                val dialog = AlertDialog.Builder(this)
                res.onSuccess { (signers, bytes) ->
                    output = bytes
                    dialog.setTitle("✅ Signature valid")
                        .setMessage(signers.joinToString("\n") { "Signed by ${it.name}\n${it.date}" + if (it.revocationOk) "" else "\n\n⚠ Could not confirm online whether this certificate was revoked." })
                        .setPositiveButton("Save PDF") { _, _ ->
                            startActivityForResult(Intent(Intent.ACTION_CREATE_DOCUMENT)
                                .addCategory(Intent.CATEGORY_OPENABLE).setType("application/pdf")
                                .putExtra(Intent.EXTRA_TITLE, "verified.pdf"), 2)
                        }
                }.onFailure { dialog.setTitle("❌ Not verified").setMessage(it.message ?: "Could not check this file") }
                dialog.setNegativeButton("Close", null).show()
            }
        }.start()
    }
}
