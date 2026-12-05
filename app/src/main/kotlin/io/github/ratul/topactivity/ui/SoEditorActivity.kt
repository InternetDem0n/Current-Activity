/*
 * Current Activity - SO binary editor and ELF analyzer.
 * The source document is never modified in place. All edits are in memory
 * and can only be exported through CreateDocument as a separate file.
 */
package io.github.ratul.topactivity.ui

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

class SoEditorActivity : AppCompatActivity() {
    private var sourceUri: Uri? = null
    private var original = byteArrayOf()
    private var data = byteArrayOf()
    private val undo = ArrayDeque<ByteArray>()
    private val redo = ArrayDeque<ByteArray>()
    private lateinit var status: TextView
    private lateinit var offset: EditText
    private lateinit var bytesField: EditText
    private lateinit var searchField: EditText
    private lateinit var countField: EditText
    private lateinit var report: TextView
    private lateinit var hexView: TextView

    private val openDoc = registerForActivityResult(ActivityResultContracts.OpenDocument()) { it?.let(::openFile) }
    private val saveDoc = registerForActivityResult(ActivityResultContracts.CreateDocument("application/octet-stream")) { it?.let(::saveFile) }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        title = "SO File Editor"
        val root = LinearLayout(this).apply { orientation=LinearLayout.VERTICAL; setPadding(14) }
        val scroll=ScrollView(this)
        val body=LinearLayout(this).apply { orientation=LinearLayout.VERTICAL; setPadding(6) }
        scroll.addView(body)
        root.addView(scroll,LinearLayout.LayoutParams(-1,0,1f))
        fun label(s:String,size:Float=15f) { body.addView(TextView(this).apply { text=s; textSize=size }) }
        fun field(hintText:String, single:Boolean=true):EditText {
            return EditText(this).apply { hint=hintText; if(!single) minLines=3 }
        }
        fun btn(s:String, action:()->Unit) {
            body.addView(Button(this).apply { text=s; setOnClickListener { action() } })
        }
        label("Binary SO editor • ELF analyzer",22f)
        label("Open a shared library, inspect its ELF metadata, search bytes/strings, edit offsets, undo/redo, compare changes and export a separate copy.")
        btn("OPEN SO / BINARY FILE") { openDoc.launch(arrayOf("*/*")) }
        status=TextView(this).apply { text="No file selected"; textSize=13f }
        body.addView(status)
        label("HEX VIEW (256 bytes from selected offset)",18f)
        offset=field("Offset: decimal or 0x hexadecimal")
        offset.setText("0")
        body.addView(offset)
        btn("GO TO OFFSET") { refreshHex() }
        hexView=TextView(this).apply { setTextIsSelectable(true); typeface=android.graphics.Typeface.MONOSPACE; textSize=12f }
        body.addView(hexView)
        label("EDIT BYTES",18f)
        label("Enter bytes separated by spaces, e.g. 48 89 E5. These operations change only the in-memory copy.")
        bytesField=field("Hex bytes: 48 89 E5",false)
        body.addView(bytesField,ViewGroup.LayoutParams(-1,ViewGroup.LayoutParams.WRAP_CONTENT))
        btn("REPLACE BYTES AT OFFSET") { replaceBytes() }
        countField=field("Byte count for insert/delete")
        body.addView(countField)
        btn("INSERT BYTES AT OFFSET") { insertBytes() }
        btn("DELETE BYTES AT OFFSET") { deleteBytes() }
        btn("UNDO") { undoEdit() }
        btn("REDO") { redoEdit() }
        label("SEARCH & REPLACE",18f)
        label("Search supports ASCII text or hex bytes. Hex example: DE AD BE EF. Replace is same-length only, so later file offsets do not shift.")
        searchField=field("ASCII text or hex bytes")
        body.addView(searchField)
        btn("FIND FIRST MATCH") { findBytes() }
        btn("REPLACE ALL MATCHES (SAME LENGTH)") { replaceAll() }
        btn("COMPARE WITH ORIGINAL") { compareOriginal() }
        btn("SAVE EDITED COPY AS…") { if(data.isNotEmpty()) saveDoc.launch(outputName()) else status.text="Open a file first." }
        btn("RE-ANALYZE ELF / REFRESH VIEW") { analyze() }
        label("ELF ANALYSIS • SECTIONS • SYMBOLS • DEPENDENCIES",18f)
        report=TextView(this).apply { setTextIsSelectable(true); textSize=12f; typeface=android.graphics.Typeface.MONOSPACE }
        body.addView(report)
        setContentView(root)
        refreshHex()
    }

    private fun openFile(uri:Uri) {
        try {
            // The editor keeps an original snapshot and an editable byte-array copy.
            // Check the declared size and estimated working set before allocating.
            val declaredSize = contentResolver.openAssetFileDescriptor(uri, "r")?.use { it.length } ?: -1L
            if (declaredSize >= 0L) {
                require(declaredSize <= MAX_SIZE) { "File exceeds the 1 GiB SO Editor limit." }
                val estimatedWorkingSet = declaredSize * MEMORY_MULTIPLIER
                val safeHeapBudget = (Runtime.getRuntime().maxMemory() * HEAP_BUDGET_FRACTION).toLong()
                require(estimatedWorkingSet <= safeHeapBudget) {
                    "This file is within the 1 GiB limit, but needs about " + (estimatedWorkingSet / MIB) + " MiB of working memory. Safe app-heap budget: " + (safeHeapBudget / MIB) + " MiB."
                }
            }
            val bytes=contentResolver.openInputStream(uri)?.use { input ->
                val out=ByteArrayOutputStream(); val buffer=ByteArray(8192); var total=0L
                while(true) { val n=input.read(buffer); if(n<0) break; total+=n
                    require(total<=MAX_SIZE) { "File exceeds the 1 GiB SO Editor limit." }; out.write(buffer,0,n) }
                out.toByteArray()
            } ?: error("Could not read file.")
            require(bytes.isNotEmpty()) { "Empty file." }
            sourceUri=uri; original=bytes; data=bytes.copyOf(); undo.clear(); redo.clear()
            status.text="Opened ${uri.lastPathSegment ?: "binary"} • ${data.size} bytes • original protected"
            analyze(); refreshHex()
        } catch(e:Exception) { status.text="Open failed: ${e.message}" }
    }

    private fun parseOffset():Int {
        val raw=offset.text.toString().trim()
        val value=if(raw.startsWith("0x",true)) raw.substring(2).toLong(16) else raw.toLong()
        require(value>=0 && value<=data.size.toLong()) { "Offset must be between 0 and ${data.size}." }
        return value.toInt()
    }
    private fun parseHex(raw:String):ByteArray {
        val parts=raw.trim().split(Regex("[\\s,;:]+")).filter { it.isNotBlank() }
        require(parts.isNotEmpty()) { "Enter hexadecimal bytes." }
        require(parts.size<=MAX_EDIT) { "Maximum 16 KiB per edit." }
        return parts.map { require(it.matches(Regex("(?i)[0-9a-f]{2}"))){ "Invalid byte: $it" }; it.toInt(16).toByte() }.toByteArray()
    }
    private fun remember() {
        if(undo.size>=12) undo.removeFirst()
        undo.addLast(data.copyOf()); redo.clear()
    }
    private fun replaceBytes() {
        try { val p=parseOffset(); val patch=parseHex(bytesField.text.toString())
            require(p+patch.size<=data.size) { "Replacement extends past end of file." }
            remember(); patch.copyInto(data,p); status.text="Replaced ${patch.size} bytes at 0x${p.toString(16)} in working copy."; refreshHex()
        } catch(e:Exception) { status.text="Replace failed: ${e.message}" }
    }
    private fun insertBytes() {
        try { val p=parseOffset(); val patch=parseHex(bytesField.text.toString())
            require(data.size.toLong()+patch.size<=MAX_SIZE) { "Result exceeds the 1 GiB SO Editor limit." }
            remember(); data=data.copyOfRange(0,p)+patch+data.copyOfRange(p,data.size)
            status.text="Inserted ${patch.size} bytes at 0x${p.toString(16)}. ELF offsets after this point may need rebuilding."; refreshHex()
        } catch(e:Exception) { status.text="Insert failed: ${e.message}" }
    }
    private fun deleteBytes() {
        try { val p=parseOffset(); val n=countField.text.toString().trim().toInt()
            require(n in 1..MAX_EDIT && p+n<=data.size) { "Delete count must fit the file and be at most 16 KiB." }
            remember(); data=data.copyOfRange(0,p)+data.copyOfRange(p+n,data.size)
            status.text="Deleted $n bytes at 0x${p.toString(16)}. ELF offsets after this point may need rebuilding."; refreshHex()
        } catch(e:Exception) { status.text="Delete failed: ${e.message}" }
    }
    private fun undoEdit() {
        if(undo.isEmpty()) { status.text="Nothing to undo."; return }
        redo.addLast(data.copyOf()); data=undo.removeLast(); status.text="Undo complete."; refreshHex()
    }
    private fun redoEdit() {
        if(redo.isEmpty()) { status.text="Nothing to redo."; return }
        undo.addLast(data.copyOf()); data=redo.removeLast(); status.text="Redo complete."; refreshHex()
    }
    private fun searchPattern():ByteArray {
        val q=searchField.text.toString()
        require(q.isNotBlank()) { "Enter text or hex bytes." }
        val looksHex=q.trim().matches(Regex("(?i)([0-9a-f]{2})([\\s,;:]+[0-9a-f]{2})+"))
        return if(looksHex) parseHex(q) else q.toByteArray(Charsets.UTF_8)
    }
    private fun findBytes() {
        try { val pattern=searchPattern(); val i=indexOf(data,pattern,0)
            if(i<0) status.text="No match found." else { offset.setText("0x${i.toString(16)}"); status.text="Match at file offset 0x${i.toString(16)} ($i)."; refreshHex() }
        } catch(e:Exception) { status.text="Search failed: ${e.message}" }
    }
    private fun replaceAll() {
        try {
            val pattern=searchPattern(); val replacement=parseHex(bytesField.text.toString())
            require(pattern.size==replacement.size) { "Replacement must have exactly ${pattern.size} bytes." }
            val hits=mutableListOf<Int>(); var p=0
            while(true) { val i=indexOf(data,pattern,p); if(i<0) break; hits.add(i); p=i+pattern.size }
            require(hits.isNotEmpty()) { "No matches found." }
            remember(); hits.forEach { replacement.copyInto(data,it) }
            status.text="Replaced ${hits.size} occurrence(s). File length and later offsets unchanged."; refreshHex()
        } catch(e:Exception) { status.text="Replace-all failed: ${e.message}" }
    }
    private fun indexOf(hay:ByteArray,needle:ByteArray,start:Int):Int {
        if(needle.isEmpty() || start<0 || needle.size>hay.size) return -1
        for(i in start..hay.size-needle.size) { var ok=true
            for(j in needle.indices) if(hay[i+j]!=needle[j]) { ok=false; break }
            if(ok) return i
        }
        return -1
    }
    private fun refreshHex() {
        if(!::hexView.isInitialized) return
        if(data.isEmpty()) { hexView.text=""; return }
        try {
            val p=parseOffset(); val end=minOf(data.size,p+256); val out=StringBuilder()
            var row=p
            while(row<end) {
                val stop=minOf(row+16,end)
                out.append("%08X  ".format(row))
                for(i in row until row+16) out.append(if(i<stop) "%02X ".format(data[i].toInt() and 255) else "   ")
                out.append(" ")
                for(i in row until stop) { val v=data[i].toInt() and 255; out.append(if(v in 32..126) v.toChar() else '.') }
                out.append('\n'); row=stop
            }
            hexView.text=out.toString()
        } catch(e:Exception) { hexView.text="Invalid offset: ${e.message}" }
    }
    private fun analyze() {
        if(!::report.isInitialized || data.isEmpty()) return
        report.text=try { SoElfParser(data).report() } catch(e:Exception) { "ELF analysis error: ${e.message}" }
    }
    private fun compareOriginal() {
        if(original.isEmpty()) return
        var first=-1; val limit=minOf(original.size,data.size)
        for(i in 0 until limit) if(original[i]!=data[i]) { first=i; break }
        val changed=if(first<0 && original.size==data.size) "No differences." else "First difference: ${if(first<0) "file length" else "0x${first.toString(16)}"}\nOriginal size: ${original.size}\nEdited size: ${data.size}\nLength delta: ${data.size-original.size}"
        status.text=changed
        if(first>=0) { offset.setText("0x${first.toString(16)}"); refreshHex() }
    }
    private fun outputName():String {
        val n=sourceUri?.lastPathSegment?.substringAfterLast('/') ?: "library.so"
        return if(n.endsWith(".so",true)) n.dropLast(3)+"-edited.so" else "$n-edited.so"
    }
    private fun saveFile(uri:Uri) {
        try { contentResolver.openOutputStream(uri,"w")?.use { it.write(data) } ?: error("Cannot write output.")
            status.text="Saved separate copy • ${data.size} bytes. Original source was not changed."
        } catch(e:Exception) { status.text="Save failed: ${e.message}" }
    }
    companion object {
        private const val MAX_SIZE=1024L*1024L*1024L
        private const val MIB=1024L*1024L
        private const val MEMORY_MULTIPLIER=3L
        private const val HEAP_BUDGET_FRACTION=0.70
        private const val MAX_EDIT=16*1024
    }
}
