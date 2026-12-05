/*
 * Current Activity - SO Analyzer and Editor
 * Copyright (C) 2026
 * Licensed under GPL-3.0-or-later.
 */
package io.github.ratul.topactivity.ui

import android.content.Intent
import android.net.Uri
import android.os.Bundle
import android.view.ViewGroup
import android.widget.Button
import android.widget.EditText
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.TextView
import androidx.activity.result.contract.ActivityResultContracts
import androidx.appcompat.app.AppCompatActivity
import androidx.core.view.setPadding
import java.io.ByteArrayOutputStream
import java.nio.ByteBuffer
import java.nio.ByteOrder
import kotlin.math.min

/**
 * Read-only ELF inspection plus an explicit hex patch workflow.
 * The selected source is never overwritten: Save always creates a new document.
 */
class SoEditorActivity : AppCompatActivity() {
    private var sourceUri: Uri? = null
    private var original = byteArrayOf()
    private var working = byteArrayOf()
    private lateinit var report: TextView
    private lateinit var hexInput: EditText
    private lateinit var searchInput: EditText
    private lateinit var status: TextView

    private val openFile = registerForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
        if (uri != null) loadFile(uri)
    }
    private val saveCopy = registerForActivityResult(ActivityResultContracts.CreateDocument("application/octet-stream")) { uri ->
        if (uri != null) writeCopy(uri)
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        title = "SO Editor & Analyzer"
        val root = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(18)
        }
        val scroll = ScrollView(this)
        val content = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL; setPadding(8) }
        scroll.addView(content)
        root.addView(scroll, LinearLayout.LayoutParams(-1, 0, 1f))
        fun button(label: String, action: () -> Unit) {
            content.addView(Button(this).apply { text = label; setOnClickListener { action() } })
        }
        content.addView(TextView(this).apply {
            text = "Inspect ELF shared libraries (.so). The original file is kept unchanged. Editing is applied to an in-memory copy and exported as a new file."
            textSize = 14f
        })
        button("Open .so file") { openFile.launch(arrayOf("*/*")) }
        status = TextView(this).apply { text = "No file selected"; textSize = 13f }
        content.addView(status)
        content.addView(TextView(this).apply { text = "ELF analysis"; textSize = 20f })
        report = TextView(this).apply { textIsSelectable = true; textSize = 13f }
        content.addView(report)
        content.addView(TextView(this).apply { text = "Search printable strings"; textSize = 18f })
        searchInput = EditText(this).apply { hint = "Text to find in strings" }
        content.addView(searchInput)
        button("Search strings") { searchStrings() }
        content.addView(TextView(this).apply { text = "Hex editor (first 4 KiB)"; textSize = 18f })
        content.addView(TextView(this).apply {
            text = "Format: space-separated hexadecimal bytes, for example 7F 45 4C 46. Apply replaces bytes from offset 0 in the working copy. Keep the original file backed up."
            textSize = 12f
        })
        hexInput = EditText(this).apply {
            hint = "Hex bytes appear here after opening a file"
            minLines = 5
            setTextIsSelectable(true)
        }
        content.addView(hexInput, ViewGroup.LayoutParams(-1, ViewGroup.LayoutParams.WRAP_CONTENT))
        button("Load first 4 KiB into hex editor") { loadHex() }
        button("Apply hex bytes to working copy") { applyHex() }
        button("Save modified copy…") { if (working.isNotEmpty()) saveCopy.launch(suggestedName()) else status.text = "Open a file first." }
        button("Export unchanged copy…") { if (original.isNotEmpty()) { working = original.copyOf(); saveCopy.launch(suggestedName()) } else status.text = "Open a file first." }
        setContentView(root)
    }

    private fun loadFile(uri: Uri) {
        try {
            val bytes = contentResolver.openInputStream(uri)?.use { input ->
                val out = ByteArrayOutputStream()
                val buffer = ByteArray(8192)
                var total = 0
                while (true) {
                    val n = input.read(buffer)
                    if (n < 0) break
                    total += n
                    require(total <= MAX_FILE_SIZE) { "File is larger than 64 MiB. Choose a smaller library." }
                    out.write(buffer, 0, n)
                }
                out.toByteArray()
            } ?: error("Unable to read selected file.")
            require(bytes.isNotEmpty()) { "The selected file is empty." }
            sourceUri = uri
            original = bytes
            working = bytes.copyOf()
            status.text = "Loaded ${uri.lastPathSegment ?: "library"} • ${bytes.size} bytes"
            report.text = ElfReport(bytes).render()
            hexInput.setText(bytes.take(4096).joinToString(" ") { "%02X".format(it.toInt() and 0xff) })
        } catch (e: Exception) {
            status.text = "Open failed: ${e.message ?: e.javaClass.simpleName}"
        }
    }

    private fun loadHex() {
        if (working.isEmpty()) { status.text = "Open a file first."; return }
        hexInput.setText(working.take(4096).joinToString(" ") { "%02X".format(it.toInt() and 0xff) })
    }

    private fun applyHex() {
        if (working.isEmpty()) { status.text = "Open a file first."; return }
        try {
            val tokens = hexInput.text.toString().trim().split(Regex("[\\s,;]+")).filter { it.isNotBlank() }
            require(tokens.isNotEmpty()) { "Enter at least one hexadecimal byte." }
            require(tokens.size <= 4096) { "Edit is limited to 4096 bytes per operation." }
            val patch = tokens.map {
                require(it.matches(Regex("(?i)[0-9a-f]{2}"))) { "Invalid byte '$it'. Use exactly two hex digits per byte." }
                it.toInt(16).toByte()
            }.toByteArray()
            require(patch.size <= working.size) { "Patch cannot extend the file. Choose an existing range." }
            patch.copyInto(working, 0)
            status.text = "Applied ${patch.size} bytes at offset 0 to the working copy. Original remains unchanged."
            report.text = ElfReport(working).render()
        } catch (e: Exception) {
            status.text = "Edit not applied: ${e.message}"
        }
    }

    private fun searchStrings() {
        if (working.isEmpty()) { status.text = "Open a file first."; return }
        val query = searchInput.text.toString()
        if (query.isEmpty()) { status.text = "Enter text to search for."; return }
        val text = working.toString(Charsets.ISO_8859_1)
        val index = text.indexOf(query, ignoreCase = true)
        status.text = if (index >= 0) "First match at file offset 0x${index.toString(16).uppercase()} ($index)." else "No match found."
    }

    private fun suggestedName(): String {
        val name = sourceUri?.lastPathSegment?.substringAfterLast('/') ?: "library.so"
        return if (name.endsWith(".so", true)) name.removeSuffix(".so") + "-edited.so" else "$name-edited.so"
    }

    private fun writeCopy(uri: Uri) {
        try {
            contentResolver.openOutputStream(uri, "w")?.use { it.write(working) }
                ?: error("Unable to create output file.")
            status.text = "Saved a separate copy (${working.size} bytes). Source file was not overwritten."
        } catch (e: Exception) {
            status.text = "Save failed: ${e.message}"
        }
    }

    private class ElfReport(private val b: ByteArray) {
        private fun u8(i: Int) = b[i].toInt() and 0xff
        private fun u16(i: Int): Int = if (little) u8(i) or (u8(i + 1) shl 8) else (u8(i) shl 8) or u8(i + 1)
        private fun u32(i: Int): Long = if (little) {
            (u8(i).toLong() or (u8(i+1).toLong() shl 8) or (u8(i+2).toLong() shl 16) or (u8(i+3).toLong() shl 24))
        } else ((u8(i).toLong() shl 24) or (u8(i+1).toLong() shl 16) or (u8(i+2).toLong() shl 8) or u8(i+3).toLong())
        private fun u64(i: Int): Long {
            val v = if (little) ByteBuffer.wrap(b, i, 8).order(ByteOrder.LITTLE_ENDIAN).long
                    else ByteBuffer.wrap(b, i, 8).order(ByteOrder.BIG_ENDIAN).long
            return v
        }
        private val valid get() = b.size >= 16 && b[0] == 0x7f.toByte() && b[1] == 0x45.toByte() && b[2] == 0x4c.toByte() && b[3] == 0x46.toByte()
        private val is64 get() = valid && u8(4) == 2
        private val little get() = valid && u8(5) == 1
        fun render(): String {
            if (!valid) return "Not a valid ELF file (missing ELF magic). It may be another binary format."
            if (u8(4) !in 1..2 || u8(5) !in 1..2) return "ELF header found, but class or byte order is invalid."
            val machine = u16(18)
            val arch = when (machine) {
                3 -> "x86"; 8 -> "MIPS"; 20 -> "PowerPC"; 21 -> "PowerPC64"
                40 -> "ARM (32-bit)"; 62 -> "x86-64"; 183 -> "AArch64 (ARM64)"; 243 -> "RISC-V"
                else -> "Unknown (e_machine=$machine)"
            }
            val type = when (u16(16)) { 1 -> "Relocatable"; 2 -> "Executable"; 3 -> "Shared object"; 4 -> "Core"; else -> "Other" }
            val bits = if (is64) 64 else 32
            val phoff = if (is64) u64(32) else u32(28)
            val shoff = if (is64) u64(40) else u32(32)
            val phentsize = u16(if (is64) 54 else 42)
            val phnum = u16(if (is64) 56 else 44)
            val shentsize = u16(if (is64) 58 else 46)
            val shnum = u16(if (is64) 60 else 48)
            val lines = mutableListOf(
                "Format: ELF shared library / executable",
                "Class: ELF$bits",
                "Architecture: $arch",
                "Byte order: ${if (little) "Little-endian" else "Big-endian"}",
                "Object type: $type",
                "Entry point: 0x${(if (is64) u64(24) else u32(24)).toString(16)}",
                "Program headers: $phnum (entry size $phentsize, offset $phoff)",
                "Section headers: $shnum (entry size $shentsize, offset $shoff)",
                "File size: ${b.size} bytes"
            )
            if (shoff >= 0 && shoff < b.size && shentsize > 0 && shnum > 0 && shnum < 4096) {
                val end = shoff + shentsize.toLong() * shnum
                if (end <= b.size) {
                    lines += ""
                    lines += "Sections (name indexes require section-name table):"
                    repeat(shnum) { n ->
                        val p = (shoff + n.toLong() * shentsize).toInt()
                        val name = u32(p).toString()
                        val flags = if (is64) u64(p + 8) else u32(p + 8)
                        val offset = if (is64) u64(p + 24) else u32(p + 16)
                        val size = if (is64) u64(p + 32) else u32(p + 20)
                        lines += "[$n] nameIndex=$name flags=0x${flags.toString(16)} offset=0x${offset.toString(16)} size=$size"
                    }
                } else lines += "Section table is outside the file; header may be damaged."
            }
            lines += ""
            lines += "Printable strings (first 120):"
            val strings = Regex("[ -~]{4,}").findAll(b.toString(Charsets.ISO_8859_1)).take(120).map { it.value }
            lines += strings.toList().ifEmpty { listOf("(none found)") }
            return lines.joinToString("\n")
        }
        companion object { const val UNUSED = 0 }
    }

    companion object { private const val MAX_FILE_SIZE = 64 * 1024 * 1024 }
}
