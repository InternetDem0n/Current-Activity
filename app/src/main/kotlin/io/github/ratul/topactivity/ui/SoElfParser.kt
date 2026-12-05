/*
 * ELF metadata reader for Current Activity.
 * Bounds-checked parser: malformed offsets are reported, never trusted.
 */
package io.github.ratul.topactivity.ui

import java.nio.ByteBuffer
import java.nio.ByteOrder

internal class SoElfParser(private val data: ByteArray) {
    data class Section(val index:Int, val name:String, val type:Long, val flags:Long, val offset:Long, val size:Long, val link:Long, val info:Long, val entrySize:Long)
    private val valid = data.size >= 16 && data[0] == 0x7f.toByte() && data[1] == 69.toByte() && data[2] == 76.toByte() && data[3] == 70.toByte()
    private val is64 = valid && (data[4].toInt() and 255) == 2
    private val little = valid && (data[5].toInt() and 255) == 1
    private val order = if (little) ByteOrder.LITTLE_ENDIAN else ByteOrder.BIG_ENDIAN
    private fun u8(p:Long):Int { require(p>=0 && p<data.size); return data[p.toInt()].toInt() and 255 }
    private fun u16(p:Long):Long { require(p>=0 && p+2<=data.size); return ByteBuffer.wrap(data,p.toInt(),2).order(order).short.toLong() and 65535 }
    private fun u32(p:Long):Long { require(p>=0 && p+4<=data.size); return ByteBuffer.wrap(data,p.toInt(),4).order(order).int.toLong() and 0xffffffffL }
    private fun s32(p:Long):Long { require(p>=0 && p+4<=data.size); return ByteBuffer.wrap(data,p.toInt(),4).order(order).int.toLong() }
    private fun u64(p:Long):Long { require(p>=0 && p+8<=data.size); return ByteBuffer.wrap(data,p.toInt(),8).order(order).long }
    private fun word(p:Long)=if(is64) u64(p) else u32(p)
    private fun cstr(off:Long, max:Long=4096):String {
        if(off<0 || off>=data.size) return ""
        val end=minOf(data.size.toLong(), off+max)
        var p=off.toInt()
        while(p<end.toInt() && data[p].toInt()!=0) p++
        return data.copyOfRange(off.toInt(),p).toString(Charsets.UTF_8).replace("\u0000","")
    }
    private fun validRange(off:Long,size:Long)=off>=0 && size>=0 && off<=data.size.toLong() && size<=data.size.toLong()-off
    fun report():String {
        if(!valid) return "Not an ELF file."
        if(data[4].toInt() !in 1..2 || data[5].toInt() !in 1..2) return "Invalid ELF class or byte order."
        return buildString {
            appendLine("ELF${if(is64) 64 else 32} • ${if(little) "Little-endian" else "Big-endian"}")
            appendLine("Architecture: ${arch(u16(18))}")
            appendLine("Type: ${when(u16(16)){1L->"Relocatable";2L->"Executable";3L->"Shared object";4L->"Core";else->"Unknown"}}")
            appendLine("Entry: 0x${word(24).toULong().toString(16)}")
            appendLine("File: ${data.size} bytes")
            appendLine("Program headers: ${u16(if(is64)56 else 44)}")
            appendLine("Sections: ${sections().size}")
            appendLine(" ")
            appendLine("Sections")
            sections().forEach { appendLine("[${it.index}] ${it.name} type=${it.type} offset=0x${it.offset.toString(16)} size=${it.size}") }
            appendLine(" ")
            appendLine("Dynamic dependencies")
            val needed = dependencies()
            if(needed.isEmpty()) appendLine("(none found)") else needed.forEach { appendLine(it) }
            appendLine(" ")
            appendLine("Symbols (up to 500)")
            val syms = symbols()
            if(syms.isEmpty()) appendLine("(no symbol table or section headers unavailable)") else syms.forEach { appendLine(it) }
            appendLine(" ")
            appendLine("Relocation sections")
            sections().filter { it.type==4L || it.type==9L }.forEach { appendLine("${it.name}: ${if(it.entrySize>0) it.size/it.entrySize else "?"} entries") }
            appendLine(" ")
            appendLine("Printable strings (first 200)")
            Regex("[ -~]{4,}").findAll(data.toString(Charsets.ISO_8859_1)).take(200).forEach { appendLine(it.value) }
        }
    }
    fun sections():List<Section> {
        if(!valid) return emptyList()
        return try {
            val off=word(if(is64)40 else 32); val ents=u16(if(is64)58 else 46); val count=u16(if(is64)60 else 48).toInt(); val namesIndex=u16(if(is64)62 else 50).toInt()
            if(ents<=0 || count<=0 || count>8192 || !validRange(off,ents*count)) return emptyList()
            val raw=(0 until count).map { i ->
                val p=off+i*ents; Section(i,"",u32(p+4),if(is64)u64(p+8) else u32(p+8),word(p+(if(is64)24 else 16)),word(p+(if(is64)32 else 20)),u32(p+(if(is64)40 else 24)),u32(p+(if(is64)44 else 28)),word(p+(if(is64)56 else 36)))
            }
            val str=raw.getOrNull(namesIndex)
            raw.map { s -> s.copy(name=if(str!=null && validRange(str.offset,str.size)) cstr(str.offset+sNameOffset(s.index,off,ents),256) else "section_${s.index}") }
        } catch(_:Exception) { emptyList() }
    }
    private fun sNameOffset(index:Int, table:Long, ent:Long):Long = try { u32(table+index*ent) } catch(_:Exception){0}
    fun symbols():List<String> {
        val sec=sections(); val out= mutableListOf<String>()
        for(s in sec.filter { it.type==2L || it.type==11L }) {
            val str=sec.getOrNull(s.link.toInt()) ?: continue
            if(!validRange(s.offset,s.size) || !validRange(str.offset,str.size)) continue
            val ent=if(s.entrySize>0) s.entrySize else if(is64)24 else 16
            if(ent<=0) continue
            val n=minOf(500L,s.size/ent).toInt()
            for(i in 0 until n) try {
                val p=s.offset+i*ent; val nameOff=u32(p); val info=u8(p+(if(is64)4 else 12)); val shndx=u16(p+(if(is64)6 else 14))
                val value=word(p+(if(is64)8 else 4)); val size=word(p+(if(is64)16 else 8))
                val name=cstr(str.offset+nameOff,512)
                if(name.isNotEmpty()) {
                    val bind=when(info shr 4){0->"LOCAL";1->"GLOBAL";2->"WEAK";else->"BIND${info shr 4}"}
                    val kind=when(info and 15){0->"NOTYPE";1->"OBJECT";2->"FUNC";3->"SECTION";4->"FILE";6->"TLS";else->"TYPE${info and 15}"}
                    out.add("${s.name}: $bind $kind ${if(shndx==0L) "UND" else "SHN$shndx"} 0x${value.toULong().toString(16)} size=$size $name")
                }
            } catch(_:Exception) { }
        }
        return out
    }
    fun dependencies():List<String> {
        val sec=sections(); val out= mutableListOf<String>()
        for(s in sec.filter { it.type==6L }) {
            val str=sec.getOrNull(s.link.toInt()) ?: continue
            if(!validRange(s.offset,s.size) || !validRange(str.offset,str.size)) continue
            val ent=if(is64)16L else 8L; var p=s.offset
            while(p+ent<=s.offset+s.size) try {
                val tag=s32(p); val value=word(p+if(is64)8 else 4)
                if(tag==1L) out.add(cstr(str.offset+value,1024))
                p+=ent
            } catch(_:Exception){break}
        }
        return out.distinct()
    }
    private fun arch(m:Long)=when(m){3L->"x86";8L->"MIPS";40L->"ARM";62L->"x86-64";183L->"AArch64 / ARM64";243L->"RISC-V";else->"machine $m"}
}
