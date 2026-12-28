package com.proprince.proxy

import android.Manifest
import android.content.ContentValues
import android.content.Context
import android.content.pm.PackageManager
import android.graphics.Bitmap
import android.graphics.BitmapFactory
import android.graphics.Canvas
import android.graphics.Color
import android.graphics.pdf.PdfRenderer
import android.media.MediaMetadataRetriever
import android.net.Uri
import android.os.Build
import android.os.Environment
import android.os.ParcelFileDescriptor
import android.provider.MediaStore
import android.util.LruCache
import android.webkit.MimeTypeMap
import androidx.core.content.ContextCompat
import org.json.JSONArray
import org.json.JSONObject
import java.io.BufferedInputStream
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.FileInputStream
import java.io.FileOutputStream
import java.io.IOException
import java.io.InputStream
import java.io.OutputStream
import java.io.RandomAccessFile
import java.util.concurrent.Semaphore
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.Socket
import java.net.URLDecoder
import java.net.URLEncoder
import java.security.SecureRandom
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicBoolean

class FileShareServer(
    private val context: Context,
    private val port: Int = PORT
) {

    private val running = AtomicBoolean(false)
    private var serverSocket: ServerSocket? = null
    private var executor: ExecutorService? = null
    private val validSessions = ConcurrentHashMap.newKeySet<String>()
    private val secureRandom = SecureRandom()
    private val thumbDecodeLimiter = Semaphore(3)
    private val thumbCache = object : LruCache<String, ByteArray>(THUMB_CACHE_MAX_BYTES) {
        override fun sizeOf(key: String, value: ByteArray): Int = value.size
    }

    fun start() {
        if (!running.compareAndSet(false, true)) return

        val socket = ServerSocket().apply {
            reuseAddress = true
            bind(InetSocketAddress(InetAddress.getByName("0.0.0.0"), port), 128)
        }
        serverSocket = socket

        val pool = Executors.newCachedThreadPool()
        executor = pool

        pool.execute {
            while (running.get()) {
                try {
                    val client = socket.accept()
                    pool.execute { handleClient(client) }
                } catch (_: Exception) {
                    if (!running.get()) break
                }
            }
        }
    }

    fun stop() {
        if (!running.compareAndSet(true, false)) return
        validSessions.clear()
        thumbCache.evictAll()
        try {
            serverSocket?.close()
        } catch (_: Exception) {
        }
        serverSocket = null
        executor?.shutdownNow()
        executor = null
    }

    fun invalidateSessions() {
        validSessions.clear()
    }

    private fun handleClient(clientSocket: Socket) {
        try {
            clientSocket.tcpNoDelay = true
            clientSocket.soTimeout = SOCKET_TIMEOUT_MS

            val input = BufferedInputStream(clientSocket.getInputStream(), STREAM_BUFFER_SIZE)
            val output = clientSocket.getOutputStream()

            val requestLine = readLine(input) ?: return
            if (requestLine.isBlank()) return

            val parts = requestLine.split(" ")
            if (parts.size < 2) return

            val method = parts[0].uppercase()
            val rawTarget = parts[1]

            val headers = HashMap<String, String>()
            while (true) {
                val line = readLine(input) ?: break
                if (line.isEmpty()) break
                val colonIdx = line.indexOf(':')
                if (colonIdx > 0) {
                    val name = line.substring(0, colonIdx).trim().lowercase()
                    val value = line.substring(colonIdx + 1).trim()
                    headers[name] = value
                }
            }

            if (headers["expect"]?.equals("100-continue", ignoreCase = true) == true) {
                output.write("HTTP/1.1 100 Continue\r\n\r\n".toByteArray(Charsets.ISO_8859_1))
                output.flush()
            }

            if (method == "OPTIONS") {
                sendNoContent(output)
                return
            }

            val qIdx = rawTarget.indexOf('?')
            val path = if (qIdx >= 0) rawTarget.substring(0, qIdx) else rawTarget
            val queryParams = if (qIdx >= 0) parseQuery(rawTarget.substring(qIdx + 1)) else emptyMap()
            val sessionToken = extractCookie(headers["cookie"], SESSION_COOKIE_NAME)
            val authenticated = sessionToken != null && validSessions.contains(sessionToken)

            when {
                method == "GET" && path == "/api/ping" -> {
                    sendJson(output, "200 OK", "{\"app\":\"ProPrince\",\"port\":$PORT}")
                }
                method == "POST" && path == "/api/verify-pin" -> {
                    handleVerifyPin(headers, input, output)
                }
                method == "POST" && path == "/api/logout" -> {
                    if (sessionToken != null) {
                        validSessions.remove(sessionToken)
                    }
                    sendJson(
                        output = output,
                        status = "200 OK",
                        json = "{\"ok\":true}",
                        extraHeaders = listOf("Set-Cookie: $SESSION_COOKIE_NAME=; Path=/; Max-Age=0; HttpOnly; SameSite=Lax")
                    )
                }
                method == "GET" && (path == "/" || path == "/index.html") -> {
                    val html = if (authenticated) DASHBOARD_HTML else LOGIN_HTML
                    sendHtml(output, html)
                }
                !authenticated -> {
                    sendJson(output, "401 Unauthorized", "{\"ok\":false,\"error\":\"Unauthorized\"}")
                }
                method == "GET" && path == "/api/files" -> {
                    handleListFiles(output)
                }
                method == "GET" && path == "/api/files/list" -> {
                    handleBrowseStorage(queryParams["path"].orEmpty(), output)
                }
                method == "GET" && path == "/api/files/category" -> {
                    handleBrowseCategory(queryParams, output)
                }
                method == "GET" && path == "/api/files/download" -> {
                    handleDownloadStorageFile(queryParams["path"].orEmpty(), output)
                }
                method == "GET" && path == "/api/files/thumb" -> {
                    handleStorageThumbnail(queryParams["path"].orEmpty(), output)
                }
                method == "GET" && path == "/api/files/view" -> {
                    handleViewStorageFile(queryParams["path"].orEmpty(), headers, output)
                }
                method == "POST" && path == "/api/clear" -> {
                    ShareQueueManager.clear()
                    sendJson(output, "200 OK", "{\"ok\":true}")
                }
                method == "POST" && path == "/api/remove" -> {
                    val id = queryParams["id"].orEmpty()
                    if (id.isNotEmpty()) {
                        ShareQueueManager.removeById(id)
                    }
                    sendJson(output, "200 OK", "{\"ok\":true}")
                }
                (method == "POST" || method == "PUT") && path == "/api/upload" -> {
                    handleUpload(headers, queryParams, input, output)
                }
                method == "GET" && path == "/api/download/secondary-launcher" -> {
                    handleDownloadSecondaryLauncher(output)
                }
                method == "GET" && path.startsWith("/api/download/") -> {
                    val id = path.removePrefix("/api/download/").substringBefore('/')
                    handleDownload(id, output)
                }
                method == "GET" && path == "/api/mirror/status" -> {
                    handleMirrorStatus(output)
                }
                method == "GET" && path == "/api/mirror/stream" -> {
                    handleMirrorStream(clientSocket, output)
                }
                method == "POST" && path == "/api/mirror/input" -> {
                    handleMirrorInput(headers, input, output)
                }
                else -> {
                    sendJson(output, "404 Not Found", "{\"ok\":false,\"error\":\"Not found\"}")
                }
            }
        } catch (_: Exception) {
        } finally {
            closeQuietly(clientSocket)
        }
    }

    private fun hasAllFilesAccess(): Boolean {
        return if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            Environment.isExternalStorageManager()
        } else {
            ContextCompat.checkSelfPermission(
                context,
                Manifest.permission.READ_EXTERNAL_STORAGE
            ) == PackageManager.PERMISSION_GRANTED
        }
    }

    private fun resolveSafeStorageFile(relativePath: String): Pair<File, File>? {
        val rootDir = Environment.getExternalStorageDirectory().canonicalFile
        val cleaned = relativePath
            .replace('\\', '/')
            .trim()
            .trimStart('/')
        val candidate = if (cleaned.isEmpty()) rootDir else File(rootDir, cleaned)
        val canonical = try {
            candidate.canonicalFile
        } catch (_: Exception) {
            return null
        }
        val rootPrefix = rootDir.path.trimEnd(File.separatorChar) + File.separatorChar
        if (canonical.path != rootDir.path && !canonical.path.startsWith(rootPrefix)) {
            return null
        }
        return rootDir to canonical
    }

    private fun buildStorageShortcuts(rootDir: File): JSONArray {
        val screenshotsPath = when {
            File(rootDir, "Pictures/Screenshots").isDirectory -> "Pictures/Screenshots"
            File(rootDir, "DCIM/Screenshots").isDirectory -> "DCIM/Screenshots"
            else -> "Pictures/Screenshots"
        }
        val whatsappPath = when {
            File(rootDir, "Android/media/com.whatsapp/WhatsApp/Media").isDirectory ->
                "Android/media/com.whatsapp/WhatsApp/Media"
            File(rootDir, "WhatsApp/Media").isDirectory -> "WhatsApp/Media"
            else -> "Android/media/com.whatsapp/WhatsApp/Media"
        }
        val list = listOf(
            "Internal Storage" to "",
            "Downloads" to "Download",
            "Screenshots" to screenshotsPath,
            "Camera" to "DCIM/Camera",
            "WhatsApp Media" to whatsappPath,
            "Documents" to "Documents"
        )
        val arr = JSONArray()
        for ((label, p) in list) {
            arr.put(JSONObject().apply {
                put("label", label)
                put("path", p)
            })
        }
        return arr
    }

    private fun handleBrowseStorage(relativePath: String, output: OutputStream) {
        val rootDir = Environment.getExternalStorageDirectory().canonicalFile
        if (!hasAllFilesAccess()) {
            val res = JSONObject().apply {
                put("ok", false)
                put("permissionMissing", true)
                put("error", "Grant 'All Files Access' in the Pro Prince app on your phone to browse storage.")
                put("shortcuts", buildStorageShortcuts(rootDir))
            }
            sendJson(output, "200 OK", res.toString())
            return
        }

        val resolved = resolveSafeStorageFile(relativePath)
        if (resolved == null) {
            sendJson(output, "403 Forbidden", "{\"ok\":false,\"error\":\"Invalid path\"}")
            return
        }

        val (safeRoot, targetDir) = resolved
        if (!targetDir.exists() || !targetDir.isDirectory) {
            val res = JSONObject().apply {
                put("ok", false)
                put("error", "Folder not found: $relativePath")
                put("shortcuts", buildStorageShortcuts(safeRoot))
            }
            sendJson(output, "200 OK", res.toString())
            return
        }

        val children = targetDir.listFiles()?.toList().orEmpty()
            .filter { !it.name.startsWith(".") }
            .sortedWith(
                compareByDescending<File> { it.isDirectory }
                    .thenByDescending { it.lastModified() }
            )

        val entries = JSONArray()
        for (f in children) {
            val rel = f.canonicalFile.path
                .removePrefix(safeRoot.path)
                .trimStart(File.separatorChar)
                .replace(File.separatorChar, '/')
            val isDir = f.isDirectory
            val size = if (isDir) 0L else f.length()
            val ext = if (isDir) "" else f.name.substringAfterLast('.', "").lowercase()
            val mime = if (isDir) "inode/directory" else resolveMimeType(f.name, null)
            val kind = when {
                isDir -> "dir"
                ext in IMAGE_THUMB_EXTS -> "image"
                ext in VIDEO_THUMB_EXTS -> "video"
                ext == "pdf" -> "pdf"
                else -> "file"
            }
            val hasThumb = kind == "image" || kind == "video" || kind == "pdf"

            entries.put(JSONObject().apply {
                put("name", f.name)
                put("path", rel)
                put("isDir", isDir)
                put("size", size)
                put("sizeText", if (isDir) "Folder" else TrafficStats.formatBytes(size))
                put("modified", f.lastModified())
                put("ext", ext)
                put("mimeType", mime)
                put("kind", kind)
                put("hasThumb", hasThumb)
            })
        }

        val currentRel = targetDir.path
            .removePrefix(safeRoot.path)
            .trimStart(File.separatorChar)
            .replace(File.separatorChar, '/')
        val parentRel = if (currentRel.contains('/')) {
            currentRel.substringBeforeLast('/')
        } else {
            ""
        }

        val root = JSONObject().apply {
            put("ok", true)
            put("currentPath", currentRel)
            put("parentPath", parentRel)
            put("hasParent", currentRel.isNotEmpty())
            put("shortcuts", buildStorageShortcuts(safeRoot))
            put("entries", entries)
        }
        sendJson(output, "200 OK", root.toString())
    }

    @Suppress("DEPRECATION")
    private fun handleBrowseCategory(queryParams: Map<String, String>, output: OutputStream) {
        val safeRoot = Environment.getExternalStorageDirectory().canonicalFile
        if (!hasAllFilesAccess()) {
            val res = JSONObject().apply {
                put("ok", false)
                put("permissionMissing", true)
                put("error", "Grant 'All Files Access' in the Pro Prince app on your phone to browse storage.")
                put("shortcuts", buildStorageShortcuts(safeRoot))
            }
            sendJson(output, "200 OK", res.toString())
            return
        }

        val type = queryParams["type"]?.trim()?.lowercase().orEmpty()
        val limit = (queryParams["limit"]?.toIntOrNull() ?: 200).coerceIn(1, 500)
        val offset = (queryParams["offset"]?.toIntOrNull() ?: 0).coerceAtLeast(0)

        val uri: Uri
        val selection: String?
        val selectionArgs: Array<String>?
        val allowedExts: Set<String>?

        when (type) {
            "photos" -> {
                uri = MediaStore.Images.Media.EXTERNAL_CONTENT_URI
                selection = null
                selectionArgs = null
                allowedExts = null
            }
            "videos" -> {
                uri = MediaStore.Video.Media.EXTERNAL_CONTENT_URI
                selection = null
                selectionArgs = null
                allowedExts = null
            }
            "documents" -> {
                uri = MediaStore.Files.getContentUri("external")
                selection = DOCUMENT_CATEGORY_EXTS.joinToString(" OR ") {
                    "LOWER(${MediaStore.MediaColumns.DISPLAY_NAME}) LIKE ?"
                }
                selectionArgs = DOCUMENT_CATEGORY_EXTS.map { "%.$it" }.toTypedArray()
                allowedExts = DOCUMENT_CATEGORY_EXTS
            }
            "apks" -> {
                uri = MediaStore.Files.getContentUri("external")
                selection = "LOWER(${MediaStore.MediaColumns.DISPLAY_NAME}) LIKE ?"
                selectionArgs = arrayOf("%.apk")
                allowedExts = setOf("apk")
            }
            else -> {
                sendJson(output, "400 Bad Request", "{\"ok\":false,\"error\":\"Unsupported category\"}")
                return
            }
        }

        val rootPrefix = safeRoot.path.trimEnd(File.separatorChar) + File.separatorChar
        val projection = arrayOf(
            MediaStore.MediaColumns.DATA,
            MediaStore.MediaColumns.DISPLAY_NAME,
            MediaStore.MediaColumns.SIZE,
            MediaStore.MediaColumns.DATE_MODIFIED
        )
        val sortOrder = "${MediaStore.MediaColumns.DATE_MODIFIED} DESC"

        val entries = JSONArray()
        var validCount = 0
        var hasMore = false

        try {
            context.contentResolver.query(uri, projection, selection, selectionArgs, sortOrder)?.use { cursor ->
                val dataCol = cursor.getColumnIndex(MediaStore.MediaColumns.DATA)
                if (dataCol < 0) return@use

                while (cursor.moveToNext()) {
                    val rawPath = cursor.getString(dataCol) ?: continue
                    if (rawPath.isBlank()) continue
                    if (rawPath.contains("/.")) continue

                    val file = File(rawPath)
                    val fileName = file.name
                    if (fileName.startsWith(".")) continue
                    if (!file.exists() || !file.isFile || !file.canRead()) continue

                    val ext = fileName.substringAfterLast('.', "").lowercase()
                    if (allowedExts != null && ext !in allowedExts) continue

                    val canonical = try {
                        file.canonicalFile
                    } catch (_: Exception) {
                        continue
                    }
                    if (!canonical.path.startsWith(rootPrefix)) continue

                    if (validCount < offset) {
                        validCount++
                        continue
                    }
                    if (entries.length() >= limit) {
                        hasMore = true
                        break
                    }

                    val rel = canonical.path
                        .removePrefix(safeRoot.path)
                        .trimStart(File.separatorChar)
                        .replace(File.separatorChar, '/')
                    val parentFile = canonical.parentFile
                    val folderName = if (parentFile == null || parentFile.path == safeRoot.path) {
                        "Internal Storage"
                    } else {
                        parentFile.name.ifBlank { "Internal Storage" }
                    }
                    val size = canonical.length()
                    val modified = canonical.lastModified()
                    val mime = resolveMimeType(fileName, null)
                    val kind = when {
                        type == "photos" || ext in IMAGE_THUMB_EXTS -> "image"
                        type == "videos" || ext in VIDEO_THUMB_EXTS -> "video"
                        ext == "pdf" -> "pdf"
                        else -> "file"
                    }
                    val hasThumb = kind == "image" || kind == "video" || kind == "pdf"

                    entries.put(JSONObject().apply {
                        put("name", fileName)
                        put("path", rel)
                        put("folderName", folderName)
                        put("isDir", false)
                        put("size", size)
                        put("sizeText", TrafficStats.formatBytes(size))
                        put("modified", modified)
                        put("ext", ext)
                        put("mimeType", mime)
                        put("kind", kind)
                        put("hasThumb", hasThumb)
                    })
                    validCount++
                }
            }
        } catch (e: Exception) {
            val err = JSONObject().apply {
                put("ok", false)
                put("error", e.message ?: "Unable to query category")
            }
            sendJson(output, "500 Internal Server Error", err.toString())
            return
        }

        val res = JSONObject().apply {
            put("ok", true)
            put("category", type)
            put("offset", offset)
            put("limit", limit)
            put("hasMore", hasMore)
            put("shortcuts", buildStorageShortcuts(safeRoot))
            put("entries", entries)
        }
        sendJson(output, "200 OK", res.toString())
    }

    private fun handleDownloadStorageFile(relativePath: String, output: OutputStream) {
        if (!hasAllFilesAccess()) {
            sendJson(output, "403 Forbidden", "{\"ok\":false,\"error\":\"All Files Access permission not granted\"}")
            return
        }

        val resolved = resolveSafeStorageFile(relativePath)
        if (resolved == null) {
            sendJson(output, "403 Forbidden", "{\"ok\":false,\"error\":\"Access denied\"}")
            return
        }

        val target = resolved.second
        if (!target.exists() || !target.isFile || !target.canRead()) {
            sendJson(output, "404 Not Found", "{\"ok\":false,\"error\":\"File not found\"}")
            return
        }

        val fileSize = target.length()
        val mimeType = resolveMimeType(target.name, null)

        FileInputStream(target).use { input ->
            val asciiName = target.name.replace(Regex("[^A-Za-z0-9._ -]"), "_").ifBlank { "download.bin" }
            val utf8Name = try {
                URLEncoder.encode(target.name, "UTF-8").replace("+", "%20")
            } catch (_: Exception) {
                asciiName
            }

            val headerBuilder = StringBuilder()
            headerBuilder.append("HTTP/1.1 200 OK\r\n")
            headerBuilder.append("Content-Type: $mimeType\r\n")
            headerBuilder.append("Content-Disposition: attachment; filename=\"$asciiName\"; filename*=UTF-8''$utf8Name\r\n")
            headerBuilder.append("Content-Length: $fileSize\r\n")
            headerBuilder.append("Cache-Control: no-store\r\n")
            headerBuilder.append("Connection: close\r\n\r\n")

            output.write(headerBuilder.toString().toByteArray(Charsets.ISO_8859_1))

            val buffer = ByteArray(STREAM_BUFFER_SIZE)
            var totalSent = 0L
            while (running.get()) {
                val read = input.read(buffer)
                if (read == -1) break
                output.write(buffer, 0, read)
                totalSent += read
            }
            output.flush()
            TrafficStats.addLog("Browse DL: ${target.name} (${TrafficStats.formatBytes(totalSent)})")
        }
    }

    private fun handleStorageThumbnail(relativePath: String, output: OutputStream) {
        if (!hasAllFilesAccess()) {
            sendJson(output, "403 Forbidden", "{\"ok\":false,\"error\":\"All Files Access permission not granted\"}")
            return
        }

        val resolved = resolveSafeStorageFile(relativePath)
        if (resolved == null) {
            sendJson(output, "403 Forbidden", "{\"ok\":false,\"error\":\"Access denied\"}")
            return
        }

        val target = resolved.second
        if (!target.exists() || !target.isFile || !target.canRead()) {
            sendJson(output, "404 Not Found", "{\"ok\":false,\"error\":\"File not found\"}")
            return
        }

        val ext = target.name.substringAfterLast('.', "").lowercase()
        val cacheKey = "${target.path}:${target.lastModified()}"
        var jpegBytes = thumbCache.get(cacheKey)

        if (jpegBytes == null) {
            val acquired = try {
                thumbDecodeLimiter.acquire()
                true
            } catch (_: InterruptedException) {
                false
            }
            if (!acquired) {
                sendJson(output, "503 Service Unavailable", "{\"ok\":false,\"error\":\"Busy\"}")
                return
            }
            try {
                jpegBytes = thumbCache.get(cacheKey) ?: generateThumbnailJpeg(target, ext)
                if (jpegBytes != null && jpegBytes.isNotEmpty() && jpegBytes.size <= THUMB_CACHE_MAX_ENTRY_BYTES) {
                    thumbCache.put(cacheKey, jpegBytes)
                }
            } finally {
                thumbDecodeLimiter.release()
            }
        }

        if (jpegBytes == null || jpegBytes.isEmpty()) {
            sendJson(output, "404 Not Found", "{\"ok\":false,\"error\":\"Thumbnail unavailable\"}")
            return
        }

        val headers = "HTTP/1.1 200 OK\r\n" +
            "Content-Type: image/jpeg\r\n" +
            "Content-Length: ${jpegBytes.size}\r\n" +
            "Cache-Control: private, max-age=300\r\n" +
            "Connection: close\r\n\r\n"
        output.write(headers.toByteArray(Charsets.ISO_8859_1))
        output.write(jpegBytes)
        output.flush()
    }

    private fun generateThumbnailJpeg(file: File, ext: String): ByteArray? {
        return when {
            ext in IMAGE_THUMB_EXTS -> decodeImageThumb(file)
            ext in VIDEO_THUMB_EXTS -> decodeVideoThumb(file)
            ext == "pdf" -> decodePdfThumb(file)
            else -> null
        }
    }

    private fun decodeImageThumb(file: File): ByteArray? {
        var decoded: Bitmap? = null
        var scaled: Bitmap? = null
        return try {
            val bounds = BitmapFactory.Options().apply { inJustDecodeBounds = true }
            BitmapFactory.decodeFile(file.absolutePath, bounds)
            val srcW = bounds.outWidth
            val srcH = bounds.outHeight
            if (srcW <= 0 || srcH <= 0) return null

            var sample = 1
            while ((srcW / (sample * 2)) >= THUMB_MAX_DIM || (srcH / (sample * 2)) >= THUMB_MAX_DIM) {
                sample *= 2
            }

            val opts = BitmapFactory.Options().apply {
                inSampleSize = sample
                inPreferredConfig = Bitmap.Config.RGB_565
            }
            decoded = BitmapFactory.decodeFile(file.absolutePath, opts) ?: return null
            scaled = scaleBitmapToMax(decoded, THUMB_MAX_DIM)
            compressBitmapToJpeg(scaled, THUMB_JPEG_QUALITY)
        } catch (_: Throwable) {
            null
        } finally {
            if (scaled != null && scaled !== decoded) scaled.recycle()
            decoded?.recycle()
        }
    }

    private fun decodeVideoThumb(file: File): ByteArray? {
        val retriever = MediaMetadataRetriever()
        var frame: Bitmap? = null
        var scaled: Bitmap? = null
        return try {
            retriever.setDataSource(file.absolutePath)
            frame = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O_MR1) {
                retriever.getScaledFrameAtTime(
                    1_000_000L,
                    MediaMetadataRetriever.OPTION_CLOSEST_SYNC,
                    THUMB_MAX_DIM,
                    THUMB_MAX_DIM
                ) ?: retriever.getScaledFrameAtTime(
                    0L,
                    MediaMetadataRetriever.OPTION_CLOSEST_SYNC,
                    THUMB_MAX_DIM,
                    THUMB_MAX_DIM
                ) ?: retriever.getFrameAtTime()
            } else {
                retriever.getFrameAtTime(1_000_000L, MediaMetadataRetriever.OPTION_CLOSEST_SYNC)
                    ?: retriever.getFrameAtTime()
            }
            if (frame == null) return null
            scaled = scaleBitmapToMax(frame, THUMB_MAX_DIM)
            compressBitmapToJpeg(scaled, THUMB_JPEG_QUALITY)
        } catch (_: Throwable) {
            null
        } finally {
            if (scaled != null && scaled !== frame) scaled.recycle()
            frame?.recycle()
            try {
                retriever.release()
            } catch (_: Exception) {
            }
        }
    }

    private fun decodePdfThumb(file: File): ByteArray? {
        var pfd: ParcelFileDescriptor? = null
        var renderer: PdfRenderer? = null
        var page: PdfRenderer.Page? = null
        var bitmap: Bitmap? = null
        return try {
            pfd = ParcelFileDescriptor.open(file, ParcelFileDescriptor.MODE_READ_ONLY)
            renderer = PdfRenderer(pfd)
            if (renderer.pageCount <= 0) return null
            page = renderer.openPage(0)
            val pw = page.width.coerceAtLeast(1)
            val ph = page.height.coerceAtLeast(1)
            val scale = THUMB_MAX_DIM.toFloat() / maxOf(pw, ph).toFloat()
            val dstW = (pw * scale).toInt().coerceAtLeast(1)
            val dstH = (ph * scale).toInt().coerceAtLeast(1)

            bitmap = Bitmap.createBitmap(dstW, dstH, Bitmap.Config.ARGB_8888)
            val canvas = Canvas(bitmap)
            canvas.drawColor(Color.WHITE)
            page.render(bitmap, null, null, PdfRenderer.Page.RENDER_MODE_FOR_DISPLAY)
            compressBitmapToJpeg(bitmap, THUMB_JPEG_QUALITY)
        } catch (_: Throwable) {
            null
        } finally {
            bitmap?.recycle()
            try { page?.close() } catch (_: Exception) {}
            try { renderer?.close() } catch (_: Exception) {}
            try { pfd?.close() } catch (_: Exception) {}
        }
    }

    private fun scaleBitmapToMax(src: Bitmap, maxDim: Int): Bitmap {
        val w = src.width
        val h = src.height
        val largest = maxOf(w, h)
        if (largest <= maxDim || w <= 0 || h <= 0) return src
        val ratio = maxDim.toFloat() / largest.toFloat()
        val dstW = (w * ratio).toInt().coerceAtLeast(1)
        val dstH = (h * ratio).toInt().coerceAtLeast(1)
        return Bitmap.createScaledBitmap(src, dstW, dstH, true)
    }

    private fun compressBitmapToJpeg(bmp: Bitmap, quality: Int): ByteArray {
        val baos = ByteArrayOutputStream(16 * 1024)
        bmp.compress(Bitmap.CompressFormat.JPEG, quality, baos)
        return baos.toByteArray()
    }

    private fun handleViewStorageFile(
        relativePath: String,
        headers: Map<String, String>,
        output: OutputStream
    ) {
        if (!hasAllFilesAccess()) {
            sendJson(output, "403 Forbidden", "{\"ok\":false,\"error\":\"All Files Access permission not granted\"}")
            return
        }

        val resolved = resolveSafeStorageFile(relativePath)
        if (resolved == null) {
            sendJson(output, "403 Forbidden", "{\"ok\":false,\"error\":\"Access denied\"}")
            return
        }

        val target = resolved.second
        if (!target.exists() || !target.isFile || !target.canRead()) {
            sendJson(output, "404 Not Found", "{\"ok\":false,\"error\":\"File not found\"}")
            return
        }

        val fileSize = target.length()
        val mimeType = resolveMimeType(target.name, null)
        val asciiName = target.name.replace(Regex("[^A-Za-z0-9._ -]"), "_").ifBlank { "preview.bin" }
        val utf8Name = try {
            URLEncoder.encode(target.name, "UTF-8").replace("+", "%20")
        } catch (_: Exception) {
            asciiName
        }

        val rangeHeader = headers["range"]
        if (rangeHeader != null && rangeHeader.startsWith("bytes=", ignoreCase = true) && fileSize > 0L) {
            val rangeSpec = rangeHeader.substring(6).substringBefore(',').trim()
            val dashIdx = rangeSpec.indexOf('-')
            if (dashIdx >= 0) {
                val startStr = rangeSpec.substring(0, dashIdx).trim()
                val endStr = rangeSpec.substring(dashIdx + 1).trim()
                val start: Long
                val end: Long

                if (startStr.isEmpty() && endStr.isNotEmpty()) {
                    val suffix = endStr.toLongOrNull() ?: -1L
                    if (suffix <= 0L) {
                        sendRangeNotSatisfiable(output, fileSize)
                        return
                    }
                    start = (fileSize - suffix).coerceAtLeast(0L)
                    end = fileSize - 1L
                } else {
                    val parsedStart = startStr.toLongOrNull()
                    if (parsedStart == null || parsedStart < 0L || parsedStart >= fileSize) {
                        sendRangeNotSatisfiable(output, fileSize)
                        return
                    }
                    start = parsedStart
                    val parsedEnd = if (endStr.isEmpty()) fileSize - 1L else endStr.toLongOrNull()
                    if (parsedEnd == null || parsedEnd < start) {
                        sendRangeNotSatisfiable(output, fileSize)
                        return
                    }
                    end = minOf(parsedEnd, fileSize - 1L)
                }

                val contentLength = end - start + 1L
                RandomAccessFile(target, "r").use { raf ->
                    raf.seek(start)
                    val headerBuilder = StringBuilder()
                    headerBuilder.append("HTTP/1.1 206 Partial Content\r\n")
                    headerBuilder.append("Content-Type: $mimeType\r\n")
                    headerBuilder.append("Content-Disposition: inline; filename=\"$asciiName\"; filename*=UTF-8''$utf8Name\r\n")
                    headerBuilder.append("Accept-Ranges: bytes\r\n")
                    headerBuilder.append("Content-Range: bytes $start-$end/$fileSize\r\n")
                    headerBuilder.append("Content-Length: $contentLength\r\n")
                    headerBuilder.append("Cache-Control: private, max-age=60\r\n")
                    headerBuilder.append("Connection: close\r\n\r\n")
                    output.write(headerBuilder.toString().toByteArray(Charsets.ISO_8859_1))

                    val buffer = ByteArray(STREAM_BUFFER_SIZE)
                    var remaining = contentLength
                    while (remaining > 0L && running.get()) {
                        val toRead = minOf(buffer.size.toLong(), remaining).toInt()
                        val read = raf.read(buffer, 0, toRead)
                        if (read == -1) break
                        output.write(buffer, 0, read)
                        remaining -= read
                    }
                    output.flush()
                }
                return
            }
        }

        FileInputStream(target).use { input ->
            val headerBuilder = StringBuilder()
            headerBuilder.append("HTTP/1.1 200 OK\r\n")
            headerBuilder.append("Content-Type: $mimeType\r\n")
            headerBuilder.append("Content-Disposition: inline; filename=\"$asciiName\"; filename*=UTF-8''$utf8Name\r\n")
            headerBuilder.append("Accept-Ranges: bytes\r\n")
            headerBuilder.append("Content-Length: $fileSize\r\n")
            headerBuilder.append("Cache-Control: private, max-age=60\r\n")
            headerBuilder.append("Connection: close\r\n\r\n")
            output.write(headerBuilder.toString().toByteArray(Charsets.ISO_8859_1))

            val buffer = ByteArray(STREAM_BUFFER_SIZE)
            while (running.get()) {
                val read = input.read(buffer)
                if (read == -1) break
                output.write(buffer, 0, read)
            }
            output.flush()
        }
    }

    private fun sendRangeNotSatisfiable(output: OutputStream, fileSize: Long) {
        val res = "HTTP/1.1 416 Range Not Satisfiable\r\n" +
            "Content-Range: bytes */$fileSize\r\n" +
            "Content-Length: 0\r\n" +
            "Connection: close\r\n\r\n"
        output.write(res.toByteArray(Charsets.ISO_8859_1))
        output.flush()
    }

    private fun handleVerifyPin(
        headers: Map<String, String>,
        input: InputStream,
        output: OutputStream
    ) {
        val contentLength = headers["content-length"]?.toLongOrNull() ?: 0L
        if (contentLength <= 0L || contentLength > MAX_JSON_BODY_BYTES) {
            sendJson(output, "200 OK", "{\"ok\":false}")
            return
        }

        val bodyBytes = readExactBytes(input, contentLength.toInt())
        if (bodyBytes == null) {
            sendJson(output, "200 OK", "{\"ok\":false}")
            return
        }

        val providedPin = try {
            JSONObject(String(bodyBytes, Charsets.UTF_8)).optString("pin", "").trim()
        } catch (_: Exception) {
            ""
        }

        val expectedPin = ProxyPrefs.loadPin(context)
        if (providedPin.isNotEmpty() && providedPin == expectedPin) {
            val token = generateSessionToken()
            validSessions.add(token)
            val cookieHeader = "Set-Cookie: $SESSION_COOKIE_NAME=$token; Path=/; HttpOnly; SameSite=Lax"
            sendJson(output, "200 OK", "{\"ok\":true}", listOf(cookieHeader))
        } else {
            sendJson(output, "200 OK", "{\"ok\":false}")
        }
    }

    private fun handleMirrorStatus(output: OutputStream) {
        val obj = JSONObject().apply {
            put("ok", true)
            put("mirroring", ScreenMirrorEngine.isCapturing)
            put("accessibilityEnabled", MirrorAccessibilityService.isEnabled())
            put("width", ScreenMirrorEngine.captureWidth)
            put("height", ScreenMirrorEngine.captureHeight)
        }
        sendJson(output, "200 OK", obj.toString())
    }

    private fun handleMirrorStream(clientSocket: Socket, output: OutputStream) {
        if (!ScreenMirrorEngine.isCapturing) {
            sendJson(output, "503 Service Unavailable", "{\"ok\":false,\"error\":\"Screen mirroring is not active\"}")
            return
        }

        try {
            clientSocket.soTimeout = 0
            val boundary = "proprinceframe"
            val header = "HTTP/1.1 200 OK\r\n" +
                "Content-Type: multipart/x-mixed-replace; boundary=$boundary\r\n" +
                "Cache-Control: no-store, no-cache, must-revalidate, max-age=0\r\n" +
                "Pragma: no-cache\r\n" +
                "Connection: close\r\n\r\n"
            output.write(header.toByteArray(Charsets.ISO_8859_1))
            output.flush()

            var lastSeq = -1L
            while (running.get() && ScreenMirrorEngine.isCapturing) {
                val (seq, frame) = ScreenMirrorEngine.waitForNextFrame(lastSeq, 1500L)
                if (!running.get() || !ScreenMirrorEngine.isCapturing) break
                if (frame == null || frame.isEmpty()) continue
                lastSeq = seq

                val partHeader = "--$boundary\r\n" +
                    "Content-Type: image/jpeg\r\n" +
                    "Content-Length: ${frame.size}\r\n\r\n"
                output.write(partHeader.toByteArray(Charsets.ISO_8859_1))
                output.write(frame)
                output.write("\r\n".toByteArray(Charsets.ISO_8859_1))
                output.flush()
            }
        } catch (_: Exception) {
        }
    }

    private fun handleMirrorInput(
        headers: Map<String, String>,
        input: InputStream,
        output: OutputStream
    ) {
        val contentLength = headers["content-length"]?.toLongOrNull() ?: 0L
        if (contentLength <= 0L || contentLength > MAX_JSON_BODY_BYTES) {
            sendJson(output, "400 Bad Request", "{\"ok\":false,\"error\":\"Invalid payload\"}")
            return
        }

        val bodyBytes = readExactBytes(input, contentLength.toInt())
        if (bodyBytes == null) {
            sendJson(output, "400 Bad Request", "{\"ok\":false,\"error\":\"Incomplete body\"}")
            return
        }

        if (!MirrorAccessibilityService.isEnabled()) {
            sendJson(
                output,
                "200 OK",
                "{\"ok\":false,\"error\":\"Enable Pro Prince Remote Touch in Android Accessibility Settings\"}"
            )
            return
        }

        val json = try {
            JSONObject(String(bodyBytes, Charsets.UTF_8))
        } catch (_: Exception) {
            sendJson(output, "400 Bad Request", "{\"ok\":false,\"error\":\"Malformed JSON\"}")
            return
        }

        val type = json.optString("type", "").lowercase()
        val ok = when (type) {
            "tap" -> {
                val x = json.optDouble("x", -1.0).toFloat()
                val y = json.optDouble("y", -1.0).toFloat()
                if (x in 0f..1f && y in 0f..1f) {
                    MirrorAccessibilityService.performTap(x, y)
                } else {
                    false
                }
            }
            "longpress" -> {
                val x = json.optDouble("x", -1.0).toFloat()
                val y = json.optDouble("y", -1.0).toFloat()
                if (x in 0f..1f && y in 0f..1f) {
                    MirrorAccessibilityService.performLongPress(x, y)
                } else {
                    false
                }
            }
            "swipe" -> {
                val x1 = json.optDouble("x1", -1.0).toFloat()
                val y1 = json.optDouble("y1", -1.0).toFloat()
                val x2 = json.optDouble("x2", -1.0).toFloat()
                val y2 = json.optDouble("y2", -1.0).toFloat()
                val duration = json.optLong("duration", 250L)
                if (x1 in 0f..1f && y1 in 0f..1f && x2 in 0f..1f && y2 in 0f..1f) {
                    MirrorAccessibilityService.performSwipe(x1, y1, x2, y2, duration)
                } else {
                    false
                }
            }
            "action" -> {
                val action = json.optString("action", "")
                MirrorAccessibilityService.performNavAction(action)
            }
            else -> false
        }

        if (ok) {
            sendJson(output, "200 OK", "{\"ok\":true}")
        } else {
            sendJson(output, "200 OK", "{\"ok\":false,\"error\":\"Unsupported or invalid input command\"}")
        }
    }

    private fun handleListFiles(output: OutputStream) {
        val arr = JSONArray()
        for (item in ShareQueueManager.getItems()) {
            val obj = JSONObject()
            obj.put("id", item.id)
            obj.put("name", item.name)
            obj.put("size", item.size)
            obj.put("sizeText", if (item.size >= 0L) TrafficStats.formatBytes(item.size) else "Unknown size")
            obj.put("mimeType", item.mimeType)
            arr.put(obj)
        }
        val root = JSONObject()
        root.put("ok", true)
        root.put("files", arr)
        sendJson(output, "200 OK", root.toString())
    }

    private fun handleUpload(
        headers: Map<String, String>,
        queryParams: Map<String, String>,
        input: InputStream,
        output: OutputStream
    ) {
        val contentLength = headers["content-length"]?.toLongOrNull()
        if (contentLength == null || contentLength < 0L) {
            sendJson(output, "411 Length Required", "{\"ok\":false,\"error\":\"Content-Length header required\"}")
            return
        }

        val rawName = queryParams["name"]
            ?: headers["x-file-name"]?.let { safeUrlDecode(it) }
            ?: "upload_${System.currentTimeMillis()}.bin"
        val safeName = sanitizeFileName(rawName)
        val mimeType = resolveMimeType(safeName, headers["content-type"])

        try {
            val bytesWritten = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                streamUploadToMediaStore(input, contentLength, safeName, mimeType)
            } else {
                streamUploadToLegacyDownloads(input, contentLength, safeName)
            }

            TrafficStats.addLog("Saved: $safeName (${TrafficStats.formatBytes(bytesWritten)})")

            val res = JSONObject().apply {
                put("ok", true)
                put("name", safeName)
                put("size", bytesWritten)
                put("folder", "Downloads/ProPrince")
            }
            sendJson(output, "200 OK", res.toString())
        } catch (e: Exception) {
            val err = JSONObject().apply {
                put("ok", false)
                put("error", e.message ?: "Failed to save uploaded file")
            }
            sendJson(output, "500 Internal Server Error", err.toString())
        }
    }

    private fun streamUploadToMediaStore(
        input: InputStream,
        contentLength: Long,
        fileName: String,
        mimeType: String
    ): Long {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.Q) {
            return streamUploadToLegacyDownloads(input, contentLength, fileName)
        }

        val resolver = context.contentResolver
        val values = ContentValues().apply {
            put(MediaStore.Downloads.DISPLAY_NAME, fileName)
            put(MediaStore.Downloads.MIME_TYPE, mimeType)
            put(MediaStore.Downloads.RELATIVE_PATH, Environment.DIRECTORY_DOWNLOADS + "/ProPrince")
            put(MediaStore.Downloads.IS_PENDING, 1)
        }

        val itemUri: Uri = resolver.insert(MediaStore.Downloads.EXTERNAL_CONTENT_URI, values)
            ?: throw IOException("Unable to create MediaStore entry in Downloads/ProPrince")

        var completed = false
        try {
            val written = resolver.openOutputStream(itemUri)?.use { out ->
                copyExactToStream(input, out, contentLength)
            } ?: throw IOException("Unable to open MediaStore output stream")

            if (written != contentLength) {
                throw IOException("Incomplete upload ($written / $contentLength bytes)")
            }

            val finishValues = ContentValues().apply {
                put(MediaStore.Downloads.IS_PENDING, 0)
            }
            resolver.update(itemUri, finishValues, null, null)
            completed = true
            return written
        } finally {
            if (!completed) {
                try {
                    resolver.delete(itemUri, null, null)
                } catch (_: Exception) {
                }
            }
        }
    }

    @Suppress("DEPRECATION")
    private fun streamUploadToLegacyDownloads(
        input: InputStream,
        contentLength: Long,
        fileName: String
    ): Long {
        val baseDir = Environment.getExternalStoragePublicDirectory(Environment.DIRECTORY_DOWNLOADS)
        val targetDir = File(baseDir, "ProPrince")
        val usableDir = if (targetDir.exists() || targetDir.mkdirs()) {
            targetDir
        } else {
            val fallback = File(
                context.getExternalFilesDir(Environment.DIRECTORY_DOWNLOADS) ?: context.filesDir,
                "ProPrince"
            )
            fallback.mkdirs()
            fallback
        }

        val outFile = uniqueFile(usableDir, fileName)
        var completed = false
        try {
            val written = FileOutputStream(outFile).use { out ->
                copyExactToStream(input, out, contentLength)
            }
            if (written != contentLength) {
                throw IOException("Incomplete upload ($written / $contentLength bytes)")
            }
            completed = true
            return written
        } finally {
            if (!completed) {
                try {
                    outFile.delete()
                } catch (_: Exception) {
                }
            }
        }
    }

    private fun handleDownloadSecondaryLauncher(output: OutputStream) {
        val bytes = try {
            context.assets.open("ProPrince_Secondary.py").use { it.readBytes() }
        } catch (_: Exception) {
            sendJson(output, "500 Internal Server Error", "{\"ok\":false,\"error\":\"Launcher template unavailable\"}")
            return
        }
        val headers = "HTTP/1.1 200 OK\r\n" +
            "Content-Type: text/x-python; charset=utf-8\r\n" +
            "Content-Disposition: attachment; filename=\"ProPrince_Secondary.py\"\r\n" +
            "Content-Length: ${bytes.size}\r\n" +
            "Cache-Control: no-store\r\n" +
            "Connection: close\r\n\r\n"
        output.write(headers.toByteArray(Charsets.ISO_8859_1))
        output.write(bytes)
        output.flush()
        TrafficStats.addLog("Launcher DL: ProPrince_Secondary.py")
    }

    private fun handleDownload(id: String, output: OutputStream) {
        val item = ShareQueueManager.findById(id)
        if (item == null) {
            sendJson(output, "404 Not Found", "{\"ok\":false,\"error\":\"File not found\"}")
            return
        }

        val fileStream = try {
            context.contentResolver.openInputStream(item.uri)
        } catch (_: Exception) {
            null
        }

        if (fileStream == null) {
            sendJson(output, "410 Gone", "{\"ok\":false,\"error\":\"File is no longer accessible\"}")
            return
        }

        fileStream.use { input ->
            val asciiName = item.name.replace(Regex("[^A-Za-z0-9._ -]"), "_").ifBlank { "download.bin" }
            val utf8Name = try {
                URLEncoder.encode(item.name, "UTF-8").replace("+", "%20")
            } catch (_: Exception) {
                asciiName
            }

            val headerBuilder = StringBuilder()
            headerBuilder.append("HTTP/1.1 200 OK\r\n")
            headerBuilder.append("Content-Type: ${item.mimeType}\r\n")
            headerBuilder.append("Content-Disposition: attachment; filename=\"$asciiName\"; filename*=UTF-8''$utf8Name\r\n")
            if (item.size >= 0L) {
                headerBuilder.append("Content-Length: ${item.size}\r\n")
            }
            headerBuilder.append("Cache-Control: no-store\r\n")
            headerBuilder.append("Connection: close\r\n\r\n")

            output.write(headerBuilder.toString().toByteArray(Charsets.ISO_8859_1))

            val buffer = ByteArray(STREAM_BUFFER_SIZE)
            var totalSent = 0L
            while (running.get()) {
                val read = input.read(buffer)
                if (read == -1) break
                output.write(buffer, 0, read)
                totalSent += read
            }
            output.flush()
            TrafficStats.addLog("Sent: ${item.name} (${TrafficStats.formatBytes(totalSent)})")
        }
    }

    private fun copyExactToStream(input: InputStream, output: OutputStream, totalBytes: Long): Long {
        val buffer = ByteArray(STREAM_BUFFER_SIZE)
        var remaining = totalBytes
        var written = 0L
        while (remaining > 0L && running.get()) {
            val toRead = minOf(buffer.size.toLong(), remaining).toInt()
            val read = input.read(buffer, 0, toRead)
            if (read == -1) break
            output.write(buffer, 0, read)
            remaining -= read
            written += read
        }
        output.flush()
        return written
    }

    private fun readExactBytes(input: InputStream, length: Int): ByteArray? {
        val result = ByteArray(length)
        var offset = 0
        while (offset < length) {
            val read = input.read(result, offset, length - offset)
            if (read == -1) return null
            offset += read
        }
        return result
    }

    private fun readLine(input: InputStream): String? {
        val buffer = ByteArrayOutputStream(128)
        var prev = -1
        var count = 0
        while (count < MAX_HEADER_LINE_BYTES) {
            val b = input.read()
            if (b == -1) {
                return if (buffer.size() == 0) null else buffer.toString(Charsets.ISO_8859_1.name())
            }
            if (b == '\n'.code) {
                val bytes = buffer.toByteArray()
                val length = if (prev == '\r'.code && bytes.isNotEmpty()) bytes.size - 1 else bytes.size
                return String(bytes, 0, length, Charsets.ISO_8859_1)
            }
            buffer.write(b)
            prev = b
            count++
        }
        return buffer.toString(Charsets.ISO_8859_1.name())
    }

    private fun parseQuery(query: String): Map<String, String> {
        if (query.isEmpty()) return emptyMap()
        val result = HashMap<String, String>()
        for (pair in query.split('&')) {
            if (pair.isEmpty()) continue
            val eqIdx = pair.indexOf('=')
            if (eqIdx > 0) {
                val k = safeUrlDecode(pair.substring(0, eqIdx))
                val v = safeUrlDecode(pair.substring(eqIdx + 1))
                result[k] = v
            } else {
                result[safeUrlDecode(pair)] = ""
            }
        }
        return result
    }

    private fun safeUrlDecode(value: String): String {
        return try {
            URLDecoder.decode(value, "UTF-8")
        } catch (_: Exception) {
            value
        }
    }

    private fun extractCookie(cookieHeader: String?, name: String): String? {
        if (cookieHeader.isNullOrBlank()) return null
        for (part in cookieHeader.split(';')) {
            val trimmed = part.trim()
            val eqIdx = trimmed.indexOf('=')
            if (eqIdx > 0) {
                val k = trimmed.substring(0, eqIdx).trim()
                if (k == name) {
                    return trimmed.substring(eqIdx + 1).trim()
                }
            }
        }
        return null
    }

    private fun generateSessionToken(): String {
        val bytes = ByteArray(24)
        secureRandom.nextBytes(bytes)
        val sb = StringBuilder(bytes.size * 2)
        for (b in bytes) {
            sb.append(String.format("%02x", b))
        }
        return sb.toString()
    }

    private fun sanitizeFileName(raw: String): String {
        val base = raw.substringAfterLast('/').substringAfterLast('\\')
            .replace(Regex("[\\x00-\\x1F:*?\"<>|]"), "_")
            .trim()
            .trimStart('.')
        return if (base.isBlank()) "upload_${System.currentTimeMillis()}.bin" else base.take(180)
    }

    private fun resolveMimeType(fileName: String, contentTypeHeader: String?): String {
        val cleanHeader = contentTypeHeader?.substringBefore(';')?.trim().orEmpty()
        if (cleanHeader.isNotEmpty() && !cleanHeader.equals("application/octet-stream", ignoreCase = true)) {
            return cleanHeader
        }
        val ext = fileName.substringAfterLast('.', "").lowercase()
        when (ext) {
            "jpg", "jpeg" -> return "image/jpeg"
            "png" -> return "image/png"
            "webp" -> return "image/webp"
            "gif" -> return "image/gif"
            "mp4" -> return "video/mp4"
            "mkv" -> return "video/x-matroska"
            "mov" -> return "video/quicktime"
            "3gp" -> return "video/3gpp"
            "webm" -> return "video/webm"
            "pdf" -> return "application/pdf"
        }
        if (ext.isNotEmpty()) {
            MimeTypeMap.getSingleton().getMimeTypeFromExtension(ext)?.let { return it }
        }
        return "application/octet-stream"
    }

    private fun uniqueFile(dir: File, fileName: String): File {
        var candidate = File(dir, fileName)
        if (!candidate.exists()) return candidate
        val dot = fileName.lastIndexOf('.')
        val stem = if (dot > 0) fileName.substring(0, dot) else fileName
        val ext = if (dot > 0) fileName.substring(dot) else ""
        var counter = 1
        while (candidate.exists()) {
            candidate = File(dir, "${stem}_$counter$ext")
            counter++
        }
        return candidate
    }

    private fun sendHtml(output: OutputStream, html: String) {
        val bytes = html.toByteArray(Charsets.UTF_8)
        val headers = "HTTP/1.1 200 OK\r\n" +
            "Content-Type: text/html; charset=utf-8\r\n" +
            "Content-Length: ${bytes.size}\r\n" +
            "Cache-Control: no-store\r\n" +
            "Connection: close\r\n\r\n"
        output.write(headers.toByteArray(Charsets.ISO_8859_1))
        output.write(bytes)
        output.flush()
    }

    private fun sendJson(
        output: OutputStream,
        status: String,
        json: String,
        extraHeaders: List<String> = emptyList()
    ) {
        val bytes = json.toByteArray(Charsets.UTF_8)
        val sb = StringBuilder()
        sb.append("HTTP/1.1 $status\r\n")
        sb.append("Content-Type: application/json; charset=utf-8\r\n")
        sb.append("Content-Length: ${bytes.size}\r\n")
        sb.append("Cache-Control: no-store\r\n")
        for (h in extraHeaders) {
            sb.append(h).append("\r\n")
        }
        sb.append("Connection: close\r\n\r\n")
        output.write(sb.toString().toByteArray(Charsets.ISO_8859_1))
        output.write(bytes)
        output.flush()
    }

    private fun sendNoContent(output: OutputStream) {
        val res = "HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n"
        output.write(res.toByteArray(Charsets.ISO_8859_1))
        output.flush()
    }

    private fun closeQuietly(socket: Socket?) {
        try {
            socket?.close()
        } catch (_: Exception) {
        }
    }

    companion object {
        const val PORT = 8081
        private const val SESSION_COOKIE_NAME = "pp_session"
        private const val STREAM_BUFFER_SIZE = 64 * 1024
        private const val SOCKET_TIMEOUT_MS = 180_000
        private const val MAX_HEADER_LINE_BYTES = 16 * 1024
        private const val MAX_JSON_BODY_BYTES = 4 * 1024L
        private const val THUMB_MAX_DIM = 260
        private const val THUMB_JPEG_QUALITY = 70
        private const val THUMB_CACHE_MAX_BYTES = 12 * 1024 * 1024
        private const val THUMB_CACHE_MAX_ENTRY_BYTES = 512 * 1024
        private val IMAGE_THUMB_EXTS = setOf("jpg", "jpeg", "png", "webp")
        private val VIDEO_THUMB_EXTS = setOf("mp4", "mkv", "mov", "3gp", "webm")
        private val DOCUMENT_CATEGORY_EXTS = setOf(
            "pdf", "doc", "docx", "ppt", "pptx", "xls", "xlsx", "txt", "csv", "rtf"
        )

        private val LOGIN_HTML = """
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Pro Prince • Unlock Dashboard</title>
<style>
  *{box-sizing:border-box;margin:0;padding:0}
  body{
    min-height:100vh;display:flex;align-items:center;justify-content:center;
    background:#0B1120;color:#F8FAFC;font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif;
    padding:20px;
  }
  .card{
    width:100%;max-width:380px;background:#151F32;border:1px solid #25334D;
    border-radius:18px;padding:28px 24px;text-align:center;
    box-shadow:0 20px 50px rgba(0,0,0,0.45);
  }
  .badge{
    display:inline-block;padding:4px 10px;border-radius:999px;font-size:11px;font-weight:700;
    letter-spacing:.08em;color:#38BDF8;background:rgba(56,189,248,0.12);border:1px solid rgba(56,189,248,0.28);
    margin-bottom:14px;
  }
  h1{font-size:22px;font-weight:700;margin-bottom:6px}
  p{font-size:13px;color:#94A3B8;margin-bottom:22px;line-height:1.5}
  .pin-input{
    width:100%;padding:14px 16px;font-size:28px;letter-spacing:14px;text-align:center;
    font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-weight:700;
    color:#F8FAFC;background:#0B1120;border:1px solid #25334D;border-radius:12px;
    outline:none;transition:border-color .15s;
  }
  .pin-input:focus{border-color:#38BDF8}
  .btn{
    width:100%;margin-top:16px;padding:13px 16px;border:none;border-radius:12px;
    background:#38BDF8;color:#0B1120;font-size:15px;font-weight:700;cursor:pointer;
    transition:opacity .15s;
  }
  .btn:hover{opacity:.92}
  .btn:disabled{opacity:.55;cursor:not-allowed}
  .err{
    margin-top:12px;min-height:18px;font-size:13px;color:#F87171;font-weight:500;
  }
</style>
</head>
<body>
  <div class="card">
    <div class="badge">PRO PRINCE • PORT 8081</div>
    <h1>Enter 4-Digit PIN</h1>
    <p>Unlock live screen mirroring, remote touch control, phone file browser, and file sharing.</p>
    <form id="pinForm" autocomplete="off">
      <input id="pinInput" class="pin-input" type="password" inputmode="numeric" pattern="[0-9]*" maxlength="4" placeholder="••••" autofocus required>
      <button id="submitBtn" class="btn" type="submit">Unlock Dashboard</button>
    </form>
    <div id="errMsg" class="err"></div>
  </div>
<script>
(function(){
  var form = document.getElementById('pinForm');
  var input = document.getElementById('pinInput');
  var btn = document.getElementById('submitBtn');
  var err = document.getElementById('errMsg');

  input.addEventListener('input', function(){
    input.value = input.value.replace(/[^0-9]/g, '').slice(0, 4);
    err.textContent = '';
  });

  form.addEventListener('submit', function(e){
    e.preventDefault();
    var pin = input.value.trim();
    if (pin.length !== 4) {
      err.textContent = 'Please enter a 4-digit PIN.';
      return;
    }
    btn.disabled = true;
    err.textContent = '';
    fetch('/api/verify-pin', {
      method: 'POST',
      headers: {'Content-Type': 'application/json'},
      body: JSON.stringify({pin: pin})
    }).then(function(r){ return r.json(); })
      .then(function(data){
        if (data && data.ok) {
          window.location.reload();
        } else {
          err.textContent = 'Incorrect PIN. Check the PIN shown in Pro Prince app.';
          input.value = '';
          input.focus();
          btn.disabled = false;
        }
      }).catch(function(){
        err.textContent = 'Connection error. Make sure Pro Prince is running.';
        btn.disabled = false;
      });
  });
})();
</script>
</body>
</html>
        """.trimIndent()

        private val DASHBOARD_HTML = """
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Pro Prince • Mirror &amp; File Browser</title>
<style>
  *{box-sizing:border-box;margin:0;padding:0}
  body{
    min-height:100vh;background:#0B1120;color:#F8FAFC;
    font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif;
    padding:18px;
  }
  .wrap{max-width:1320px;margin:0 auto}
  .topbar{
    display:flex;align-items:center;justify-content:space-between;gap:12px;flex-wrap:wrap;
    margin-bottom:18px;padding-bottom:14px;border-bottom:1px solid #1E293B;
  }
  .brand h1{font-size:21px;font-weight:700;letter-spacing:-0.01em}
  .brand span{font-size:12px;color:#94A3B8}
  .tabs{
    display:inline-flex;background:#151F32;border:1px solid #25334D;border-radius:10px;padding:3px;gap:3px;flex-wrap:wrap;
  }
  .tab-btn{
    padding:6px 13px;border:none;border-radius:8px;background:transparent;color:#94A3B8;
    font-size:12px;font-weight:600;cursor:pointer;transition:background .15s,color .15s;
  }
  .tab-btn.active{background:#38BDF8;color:#0B1120}
  .top-actions{display:flex;align-items:center;gap:10px}
  .pill{
    display:inline-flex;align-items:center;gap:6px;padding:4px 10px;border-radius:999px;
    font-size:11px;font-weight:700;color:#22C55E;background:rgba(34,197,94,0.12);
    border:1px solid rgba(34,197,94,0.28);
  }
  .pill-off{
    color:#94A3B8;background:rgba(148,163,184,0.1);border-color:rgba(148,163,184,0.25);
  }
  .pill-warn{
    color:#F59E0B;background:rgba(245,158,11,0.12);border-color:rgba(245,158,11,0.3);
  }
  .dot{width:7px;height:7px;border-radius:50%;background:currentColor}
  .btn{
    display:inline-flex;align-items:center;justify-content:center;gap:6px;
    padding:8px 14px;border-radius:10px;border:1px solid #25334D;background:#1E293B;
    color:#F8FAFC;font-size:13px;font-weight:600;cursor:pointer;text-decoration:none;
    transition:background .15s,border-color .15s,opacity .15s;
  }
  .btn:hover{background:#26354D;border-color:#38BDF8}
  .btn-primary{background:#38BDF8;color:#0B1120;border-color:#38BDF8}
  .btn-primary:hover{background:#7DD3FC;border-color:#7DD3FC}
  .btn-danger{color:#F87171;border-color:rgba(248,113,113,0.35);background:rgba(248,113,113,0.08)}
  .btn-danger:hover{background:rgba(248,113,113,0.18);border-color:#F87171}
  .btn-sm{padding:6px 11px;font-size:12px;border-radius:8px}

  .workspace{display:grid;grid-template-columns:420px 1fr;gap:18px;align-items:start}
  #browseColumn{display:none}
  .workspace.mode-mirror{grid-template-columns:minmax(320px,540px);justify-content:center}
  .workspace.mode-mirror #filesColumn,.workspace.mode-mirror #browseColumn{display:none}
  .workspace.mode-files{grid-template-columns:1fr}
  .workspace.mode-files #mirrorColumn,.workspace.mode-files #browseColumn{display:none}
  .workspace.mode-browse{grid-template-columns:1fr}
  .workspace.mode-browse #mirrorColumn,.workspace.mode-browse #filesColumn{display:none}
  .workspace.mode-browse #browseColumn{display:flex}
  @media (max-width:960px){
    .workspace{grid-template-columns:1fr}
  }

  .card{
    background:#151F32;border:1px solid #25334D;border-radius:16px;padding:18px;
    display:flex;flex-direction:column;gap:14px;
  }
  .card-head{display:flex;align-items:center;justify-content:space-between;gap:10px;flex-wrap:wrap}
  .card-title{font-size:16px;font-weight:700}
  .card-sub{font-size:12px;color:#94A3B8;margin-top:2px}
  .head-btns{display:flex;align-items:center;gap:6px;flex-wrap:wrap}
  .files-stack{display:flex;flex-direction:column;gap:18px}

  /* Mirror Panel & Fullscreen Wrapper */
  .mirror-badges{display:flex;align-items:center;gap:8px;flex-wrap:wrap}
  .mirror-fs-wrap{
    display:flex;flex-direction:column;gap:10px;width:100%;
  }
  .mirror-stage{
    position:relative;width:100%;min-height:460px;max-height:74vh;
    background:#060A13;border:1px solid #25334D;border-radius:16px;overflow:hidden;
    display:flex;align-items:center;justify-content:center;user-select:none;
  }
  .mirror-img{
    display:none;max-width:100%;max-height:74vh;width:auto;height:auto;
    object-fit:contain;cursor:pointer;touch-action:none;user-select:none;-webkit-user-drag:none;
  }
  .mirror-img.live{display:block}
  .mirror-placeholder{
    text-align:center;padding:32px 22px;color:#94A3B8;font-size:13px;line-height:1.6;max-width:320px;
  }
  .mirror-placeholder strong{color:#F8FAFC;display:block;font-size:15px;margin-bottom:6px}
  .ripple{
    position:absolute;width:28px;height:28px;margin-left:-14px;margin-top:-14px;
    border-radius:50%;border:2px solid #38BDF8;background:rgba(56,189,248,0.28);
    pointer-events:none;animation:rip .38s ease-out forwards;z-index:10;
  }
  .ripple.long{
    border-color:#F59E0B;background:rgba(245,158,11,0.34);
    animation:ripLong .6s ease-out forwards;
  }
  @keyframes rip{
    0%{transform:scale(0.4);opacity:1}
    100%{transform:scale(1.8);opacity:0}
  }
  @keyframes ripLong{
    0%{transform:scale(0.5);opacity:1}
    100%{transform:scale(2.3);opacity:0}
  }
  .mirror-controls{
    display:flex;flex-direction:column;gap:10px;
  }
  .sens-row{
    display:flex;align-items:center;gap:10px;background:#0F172A;border:1px solid #25334D;
    border-radius:11px;padding:7px 12px;
  }
  .sens-label{
    font-size:12px;font-weight:600;color:#94A3B8;white-space:nowrap;
  }
  .sens-val{
    font-size:12px;font-weight:700;color:#38BDF8;font-family:ui-monospace,monospace;min-width:34px;text-align:right;
  }
  .sens-slider{
    flex:1;accent-color:#38BDF8;cursor:pointer;height:5px;
  }
  .nav-bar{
    display:grid;grid-template-columns:1fr 1fr 1fr;gap:10px;
  }
  .nav-btn{
    padding:10px 8px;border-radius:11px;border:1px solid #25334D;background:#0F172A;
    color:#F8FAFC;font-size:13px;font-weight:600;cursor:pointer;transition:background .15s,border-color .15s;
  }
  .nav-btn:hover{background:#1E293B;border-color:#38BDF8}
  .nav-btn:active{transform:scale(0.97)}
  .nav-btn-exit{
    display:none;color:#F87171;border-color:rgba(248,113,113,0.4);background:rgba(248,113,113,0.1);
  }
  .nav-btn-exit:hover{background:rgba(248,113,113,0.22);border-color:#F87171}

  /* True Fullscreen Mode */
  .mirror-fs-wrap:fullscreen,
  .mirror-fs-wrap:-webkit-full-screen{
    width:100vw;height:100vh;background:#050811;
    display:flex;flex-direction:column;align-items:center;justify-content:center;
    padding:0;margin:0;gap:0;position:relative;
  }
  .mirror-fs-wrap:fullscreen .mirror-stage,
  .mirror-fs-wrap:-webkit-full-screen .mirror-stage{
    width:100vw;height:100vh;min-height:0;max-height:100vh;
    border:none;border-radius:0;background:#050811;padding-bottom:64px;
  }
  .mirror-fs-wrap:fullscreen .mirror-img,
  .mirror-fs-wrap:-webkit-full-screen .mirror-img{
    height:91vh;max-height:91vh;width:auto;max-width:100%;object-fit:contain;
  }
  .mirror-fs-wrap:fullscreen .mirror-controls,
  .mirror-fs-wrap:-webkit-full-screen .mirror-controls{
    position:fixed;bottom:12px;left:50%;transform:translateX(-50%);
    flex-direction:row;align-items:center;gap:10px;flex-wrap:nowrap;
    background:rgba(15,23,42,0.9);border:1px solid #25334D;border-radius:14px;
    padding:6px 12px;z-index:30;backdrop-filter:blur(8px);
    box-shadow:0 12px 32px rgba(0,0,0,0.55);max-width:96vw;
  }
  .mirror-fs-wrap:fullscreen .sens-row,
  .mirror-fs-wrap:-webkit-full-screen .sens-row{
    border:none;background:transparent;padding:2px 6px;gap:8px;
  }
  .mirror-fs-wrap:fullscreen .sens-slider,
  .mirror-fs-wrap:-webkit-full-screen .sens-slider{
    width:90px;flex:0 0 90px;
  }
  .mirror-fs-wrap:fullscreen .nav-bar,
  .mirror-fs-wrap:-webkit-full-screen .nav-bar{
    display:flex;align-items:center;gap:6px;
  }
  .mirror-fs-wrap:fullscreen .nav-btn,
  .mirror-fs-wrap:-webkit-full-screen .nav-btn{
    padding:7px 13px;font-size:12px;border-radius:9px;white-space:nowrap;
  }
  .mirror-fs-wrap:fullscreen .nav-btn-exit,
  .mirror-fs-wrap:-webkit-full-screen .nav-btn-exit{
    display:inline-flex;align-items:center;justify-content:center;
  }

  .mirror-hint{
    font-size:11px;color:#94A3B8;text-align:center;line-height:1.45;
  }
  .pc-launcher-box{
    display:flex;align-items:center;justify-content:space-between;gap:10px;flex-wrap:wrap;
    background:#0F172A;border:1px solid #25334D;border-radius:12px;padding:10px 12px;
  }
  .pc-launcher-info{min-width:0;flex:1}
  .pc-launcher-title{font-size:12px;font-weight:700;color:#F8FAFC}
  .pc-launcher-sub{font-size:11px;color:#94A3B8;margin-top:2px;line-height:1.35}
  .input-notice{
    display:none;font-size:12px;color:#F59E0B;background:rgba(245,158,11,0.1);
    border:1px solid rgba(245,158,11,0.28);border-radius:10px;padding:8px 10px;text-align:center;
  }
  .input-notice.show{display:block}

  /* Browse Phone Panel */
  .cat-grid{
    display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:10px;
  }
  @media (max-width:640px){
    .cat-grid{grid-template-columns:repeat(2,minmax(0,1fr))}
  }
  .cat-btn{
    display:flex;align-items:center;gap:10px;padding:11px 13px;border-radius:13px;
    border:1px solid #25334D;background:#0F172A;color:#F8FAFC;cursor:pointer;
    text-align:left;transition:border-color .15s,background .15s,transform .12s;
  }
  .cat-btn:hover{border-color:#38BDF8;background:#132038;transform:translateY(-1px)}
  .cat-btn.active{border-color:#38BDF8;background:rgba(56,189,248,0.16);box-shadow:0 0 0 1px rgba(56,189,248,0.35)}
  .cat-ico{
    width:34px;height:34px;border-radius:10px;display:flex;align-items:center;justify-content:center;
    font-size:16px;flex-shrink:0;
  }
  .cat-ico-photos{background:rgba(56,189,248,0.16);color:#38BDF8}
  .cat-ico-videos{background:rgba(168,85,247,0.18);color:#C084FC}
  .cat-ico-docs{background:rgba(245,158,11,0.16);color:#FBBF24}
  .cat-ico-apks{background:rgba(34,197,94,0.16);color:#4ADE80}
  .cat-text{min-width:0}
  .cat-name{font-size:13px;font-weight:700;line-height:1.2}
  .cat-sub{font-size:11px;color:#94A3B8;margin-top:2px}
  .gf-folder-tag{
    font-size:10px;color:#7DD3FC;background:rgba(56,189,248,0.1);border:1px solid rgba(56,189,248,0.22);
    border-radius:6px;padding:2px 6px;display:inline-block;max-width:100%;
    white-space:nowrap;overflow:hidden;text-overflow:ellipsis;align-self:flex-start;
  }
  .load-more-wrap{display:none;justify-content:center;padding-top:6px}
  .load-more-wrap.show{display:flex}
  .shortcuts{display:flex;flex-wrap:wrap;gap:8px}
  .chip{
    padding:6px 12px;border-radius:999px;border:1px solid #25334D;background:#0F172A;
    color:#CBD5E1;font-size:12px;font-weight:600;cursor:pointer;transition:all .15s;
  }
  .chip:hover{border-color:#38BDF8;color:#38BDF8}
  .chip.active{background:rgba(56,189,248,0.16);border-color:#38BDF8;color:#38BDF8}
  .browse-toolbar{
    display:flex;align-items:center;gap:8px;flex-wrap:wrap;
    background:#0F172A;border:1px solid #1E293B;border-radius:12px;padding:8px 10px;
  }
  .path-text{
    flex:1;min-width:160px;font-family:ui-monospace,monospace;font-size:12px;color:#38BDF8;
    white-space:nowrap;overflow:hidden;text-overflow:ellipsis;
  }
  .filter-input{
    width:200px;max-width:100%;padding:6px 10px;border-radius:8px;border:1px solid #25334D;
    background:#151F32;color:#F8FAFC;font-size:12px;outline:none;
  }
  .filter-input:focus{border-color:#38BDF8}
  .browse-list{display:flex;flex-direction:column;gap:8px;max-height:68vh;overflow-y:auto;padding-right:2px}
  .browse-list.view-grid{
    display:grid;grid-template-columns:repeat(auto-fill,minmax(170px,1fr));gap:12px;align-content:start;
  }
  .gf-card{
    background:#0F172A;border:1px solid #1E293B;border-radius:14px;overflow:hidden;
    display:flex;flex-direction:column;cursor:pointer;
    transition:border-color .15s,transform .15s,box-shadow .15s;
  }
  .gf-card:hover{border-color:#38BDF8;transform:translateY(-2px);box-shadow:0 10px 24px rgba(0,0,0,0.35)}
  .gf-thumb{
    position:relative;width:100%;height:142px;background:#080D19;overflow:hidden;
    display:flex;align-items:center;justify-content:center;
  }
  .gf-img{width:100%;height:100%;object-fit:cover;display:block}
  .gf-fallback{
    display:flex;flex-direction:column;align-items:center;justify-content:center;gap:6px;
    color:#94A3B8;font-size:11px;font-weight:700;letter-spacing:.05em;text-transform:uppercase;
  }
  .gf-folder-ico{
    width:52px;height:42px;border-radius:9px;background:rgba(245,158,11,0.16);
    border:1px solid rgba(245,158,11,0.38);display:flex;align-items:center;justify-content:center;
    color:#F59E0B;font-size:24px;
  }
  .gf-ext-ico{
    padding:8px 14px;border-radius:10px;background:rgba(56,189,248,0.12);
    border:1px solid rgba(56,189,248,0.3);color:#38BDF8;font-size:13px;font-weight:700;
  }
  .gf-play-badge{
    position:absolute;left:50%;top:50%;transform:translate(-50%,-50%);
    width:42px;height:42px;border-radius:50%;background:rgba(11,17,32,0.72);
    border:2px solid rgba(248,250,252,0.9);color:#F8FAFC;
    display:flex;align-items:center;justify-content:center;font-size:16px;padding-left:3px;
    box-shadow:0 4px 14px rgba(0,0,0,0.5);pointer-events:none;
  }
  .gf-corner-badge{
    position:absolute;top:8px;right:8px;padding:3px 7px;border-radius:6px;
    font-size:10px;font-weight:800;letter-spacing:.06em;pointer-events:none;
  }
  .gf-badge-pdf{background:rgba(239,68,68,0.92);color:#fff}
  .gf-badge-vid{background:rgba(15,23,42,0.82);color:#38BDF8;border:1px solid rgba(56,189,248,0.45)}
  .gf-body{padding:10px 10px 9px;display:flex;flex-direction:column;gap:7px}
  .gf-name{
    font-size:12px;font-weight:600;color:#F8FAFC;white-space:nowrap;overflow:hidden;text-overflow:ellipsis;
  }
  .gf-foot{display:flex;align-items:center;justify-content:space-between;gap:6px}
  .gf-size{font-size:11px;color:#94A3B8;font-family:ui-monospace,monospace;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
  .gf-dl{
    padding:4px 9px;border-radius:7px;background:rgba(56,189,248,0.14);border:1px solid rgba(56,189,248,0.35);
    color:#38BDF8;font-size:11px;font-weight:700;text-decoration:none;flex-shrink:0;transition:all .15s;
  }
  .gf-dl:hover{background:#38BDF8;color:#0B1120;border-color:#38BDF8}
  .list-thumb{
    width:42px;height:42px;border-radius:9px;object-fit:cover;background:#080D19;
    border:1px solid #25334D;flex-shrink:0;display:block;
  }
  .file-badge{
    display:inline-flex;align-items:center;justify-content:center;min-width:44px;height:36px;
    padding:0 6px;border-radius:9px;font-size:10px;font-weight:700;letter-spacing:.04em;
    text-transform:uppercase;flex-shrink:0;
  }
  .badge-dir{background:rgba(245,158,11,0.15);color:#F59E0B;border:1px solid rgba(245,158,11,0.3)}
  .badge-file{background:rgba(56,189,248,0.12);color:#38BDF8;border:1px solid rgba(56,189,248,0.28)}
  .badge-pdf{background:rgba(239,68,68,0.16);color:#F87171;border:1px solid rgba(239,68,68,0.35)}
  .item-click{cursor:pointer}
  .item-click:hover{border-color:#38BDF8}

  /* Lightbox Preview Modal */
  .pm-backdrop{
    position:fixed;inset:0;background:rgba(5,8,17,0.92);backdrop-filter:blur(8px);
    display:none;flex-direction:column;z-index:1000;
  }
  .pm-backdrop.open{display:flex}
  .pm-bar{
    display:flex;align-items:center;justify-content:space-between;gap:12px;
    padding:12px 18px;background:rgba(15,23,42,0.92);border-bottom:1px solid #1E293B;
  }
  .pm-meta{min-width:0;flex:1}
  .pm-title{font-size:14px;font-weight:700;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
  .pm-sub{font-size:11px;color:#94A3B8;font-family:ui-monospace,monospace;margin-top:2px}
  .pm-actions{display:flex;align-items:center;gap:8px;flex-shrink:0}
  .pm-stage{
    flex:1;display:flex;align-items:center;justify-content:center;padding:18px;overflow:auto;
  }
  .pm-img{max-width:94vw;max-height:82vh;object-fit:contain;border-radius:10px;box-shadow:0 18px 48px rgba(0,0,0,0.6)}
  .pm-video{max-width:94vw;max-height:82vh;border-radius:10px;background:#000;box-shadow:0 18px 48px rgba(0,0,0,0.6)}
  .pm-pdf{width:92vw;height:82vh;border:none;border-radius:10px;background:#fff;box-shadow:0 18px 48px rgba(0,0,0,0.6)}

  /* File Share Panel */
  .dropzone{
    border:2px dashed #334155;border-radius:14px;padding:26px 16px;text-align:center;
    background:#0F172A;cursor:pointer;transition:border-color .15s,background .15s;
  }
  .dropzone.dragover{border-color:#38BDF8;background:rgba(56,189,248,0.08)}
  .drop-icon{font-size:26px;margin-bottom:6px}
  .drop-main{font-size:14px;font-weight:600;margin-bottom:4px}
  .drop-hint{font-size:12px;color:#94A3B8}
  .progress-box{
    display:none;background:#0F172A;border:1px solid #25334D;border-radius:12px;padding:12px 14px;
  }
  .progress-box.active{display:block}
  .prog-top{display:flex;justify-content:space-between;gap:8px;font-size:12px;margin-bottom:8px}
  .prog-name{font-weight:600;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
  .prog-meta{color:#38BDF8;font-family:ui-monospace,monospace;flex-shrink:0}
  .bar-bg{height:8px;background:#1E293B;border-radius:999px;overflow:hidden}
  .bar-fill{height:100%;width:0%;background:linear-gradient(90deg,#38BDF8,#22C55E);transition:width .1s}
  .list{display:flex;flex-direction:column;gap:8px;max-height:320px;overflow-y:auto}
  .item{
    display:flex;align-items:center;justify-content:space-between;gap:10px;
    background:#0F172A;border:1px solid #1E293B;border-radius:12px;padding:10px 12px;
  }
  .item-left{display:flex;align-items:center;gap:10px;min-width:0;flex:1}
  .item-info{min-width:0;flex:1}
  .item-name{font-size:13px;font-weight:600;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
  .item-meta{font-size:11px;color:#94A3B8;margin-top:2px;font-family:ui-monospace,monospace}
  .item-actions{display:flex;align-items:center;gap:6px;flex-shrink:0}
  .ok-tag{font-size:11px;color:#22C55E;font-weight:600}
  .err-tag{font-size:11px;color:#F87171;font-weight:600}
  .empty{
    text-align:center;padding:28px 16px;color:#64748B;font-size:13px;line-height:1.6;
    background:#0F172A;border:1px dashed #1E293B;border-radius:12px;
  }
  .perm-box{
    text-align:center;padding:26px 18px;color:#F59E0B;font-size:13px;line-height:1.6;
    background:rgba(245,158,11,0.08);border:1px solid rgba(245,158,11,0.3);border-radius:12px;
  }
</style>
</head>
<body>
<div class="wrap">
  <div class="topbar">
    <div class="brand">
      <h1>Pro Prince Dashboard</h1>
      <span>Zero-ADB Live Screen Mirror, Phone Browser &amp; File Share</span>
    </div>

    <div class="tabs" role="tablist">
      <button class="tab-btn active" type="button" data-mode="split">Split View</button>
      <button class="tab-btn" type="button" data-mode="mirror">Live Mirror</button>
      <button class="tab-btn" type="button" data-mode="files">File Share</button>
      <button class="tab-btn" type="button" data-mode="browse">Browse Phone</button>
    </div>

    <div class="top-actions">
      <div class="pill"><span class="dot"></span>PORT 8081</div>
      <button id="btnLogout" class="btn btn-sm" type="button">Lock</button>
    </div>
  </div>

  <div id="workspace" class="workspace">
    <!-- Live Mirror Panel -->
    <section id="mirrorColumn" class="card">
      <div class="card-head">
        <div>
          <div class="card-title">Live Screen Mirror</div>
          <div class="card-sub">Click: tap &bull; Hold / Right-click: long-press &bull; Drag: swipe</div>
        </div>
        <div class="head-btns">
          <button id="btnFullscreen" class="btn btn-sm btn-primary" type="button">&#x26F6; Fullscreen</button>
          <button id="btnReconnect" class="btn btn-sm" type="button">Reconnect</button>
        </div>
      </div>

      <div class="mirror-badges">
        <span id="badgeMirror" class="pill pill-off"><span class="dot"></span>MIRROR OFF</span>
        <span id="badgeTouch" class="pill pill-warn"><span class="dot"></span>TOUCH OFF</span>
      </div>

      <div id="mirrorFsWrap" class="mirror-fs-wrap">
        <div id="mirrorStage" class="mirror-stage">
          <img id="mirrorImg" class="mirror-img" alt="Phone Screen" draggable="false">
          <div id="mirrorPlaceholder" class="mirror-placeholder">
            <strong>Screen Mirror is Off</strong>
            Open Pro Prince on your phone and tap <em>Start Screen Mirror</em>. The live stream will appear here automatically.
          </div>
        </div>

        <div class="mirror-controls">
          <div class="sens-row">
            <span class="sens-label">Scroll</span>
            <input id="scrollSens" class="sens-slider" type="range" min="0.5" max="4.0" step="0.1" value="2.0">
            <span id="scrollSensVal" class="sens-val">2.0x</span>
          </div>

          <div class="nav-bar">
            <button id="btnBack" class="nav-btn" type="button">&#9664; Back</button>
            <button id="btnHome" class="nav-btn" type="button">&#9679; Home</button>
            <button id="btnRecents" class="nav-btn" type="button">&#9634; Recents</button>
            <button id="btnExitFs" class="nav-btn nav-btn-exit" type="button">&#10005; Exit</button>
          </div>
        </div>
      </div>

      <div id="inputNotice" class="input-notice"></div>
      <div class="mirror-hint">Tip: Tune scroll speed anytime with the slider (also available in Fullscreen). Right-click or hold (&gt;0.5s) to long-press.</div>

      <div class="pc-launcher-box">
        <div class="pc-launcher-info">
          <div class="pc-launcher-title">Secondary Screen (PC • scrcpy)</div>
          <div class="pc-launcher-sub">Download pre-configured launcher for True Virtual Display &amp; Screen-Off Privacy Mode.</div>
        </div>
        <a class="btn btn-sm btn-primary" href="/api/download/secondary-launcher" download="ProPrince_Secondary.py">Download Launcher (.py)</a>
      </div>
    </section>

    <!-- File Share Panel -->
    <div id="filesColumn" class="files-stack">
      <!-- Laptop -> Phone -->
      <section class="card">
        <div class="card-head">
          <div>
            <div class="card-title">Laptop &rarr; Phone (Upload)</div>
            <div class="card-sub">Streams directly to Downloads/ProPrince/ on your phone</div>
          </div>
        </div>

        <div id="dropzone" class="dropzone" tabindex="0">
          <div class="drop-icon">&#8679;</div>
          <div class="drop-main">Drop files here or click to select</div>
          <div class="drop-hint">Supports multiple &amp; large files (streamed directly to disk)</div>
          <input id="fileInput" type="file" multiple style="display:none">
        </div>

        <div id="progressBox" class="progress-box">
          <div class="prog-top">
            <span id="progName" class="prog-name">Uploading...</span>
            <span id="progMeta" class="prog-meta">0%</span>
          </div>
          <div class="bar-bg"><div id="barFill" class="bar-fill"></div></div>
        </div>

        <div id="uploadHistory" class="list"></div>
      </section>

      <!-- Phone -> Laptop -->
      <section class="card">
        <div class="card-head">
          <div>
            <div class="card-title">Phone &rarr; Laptop (Download Queue)</div>
            <div id="queueSubtitle" class="card-sub">Live queue &bull; Auto-refreshes every 3s</div>
          </div>
          <div style="display:flex;gap:8px">
            <button id="btnRefresh" class="btn btn-sm" type="button">Refresh</button>
            <button id="btnClear" class="btn btn-sm btn-danger" type="button">Clear List</button>
          </div>
        </div>

        <div id="sharedList" class="list">
          <div class="empty">Loading shared files...</div>
        </div>
      </section>
    </div>

    <!-- Direct Phone File Browser Panel -->
    <section id="browseColumn" class="card">
      <div class="card-head">
        <div>
          <div class="card-title">Browse Phone Storage</div>
          <div class="card-sub">Direct high-speed download from /storage/emulated/0 (sorted newest first)</div>
        </div>
        <div class="head-btns">
          <button id="btnBrowseView" class="btn btn-sm" type="button">&#9776; List View</button>
          <button id="btnBrowseUp" class="btn btn-sm" type="button">&uarr; Up</button>
          <button id="btnBrowseRefresh" class="btn btn-sm" type="button">Refresh</button>
        </div>
      </div>

      <div id="browseCategories" class="cat-grid">
        <button class="cat-btn" type="button" data-cat="photos">
          <span class="cat-ico cat-ico-photos">&#128247;</span>
          <span class="cat-text"><span class="cat-name">Photos</span><div class="cat-sub">All images</div></span>
        </button>
        <button class="cat-btn" type="button" data-cat="videos">
          <span class="cat-ico cat-ico-videos">&#127916;</span>
          <span class="cat-text"><span class="cat-name">Videos</span><div class="cat-sub">All videos</div></span>
        </button>
        <button class="cat-btn" type="button" data-cat="documents">
          <span class="cat-ico cat-ico-docs">&#128196;</span>
          <span class="cat-text"><span class="cat-name">Documents</span><div class="cat-sub">PDF, Word, Excel</div></span>
        </button>
        <button class="cat-btn" type="button" data-cat="apks">
          <span class="cat-ico cat-ico-apks">&#128230;</span>
          <span class="cat-text"><span class="cat-name">APKs</span><div class="cat-sub">App installers</div></span>
        </button>
      </div>

      <div id="browseShortcuts" class="shortcuts"></div>

      <div class="browse-toolbar">
        <span id="browsePathText" class="path-text">/storage/emulated/0/Download</span>
        <input id="browseFilter" class="filter-input" type="text" placeholder="Filter files in folder...">
      </div>

      <div id="browseList" class="browse-list view-grid">
        <div class="empty">Click a category or folder shortcut to browse your phone.</div>
      </div>

      <div id="loadMoreWrap" class="load-more-wrap">
        <button id="btnLoadMore" class="btn btn-primary" type="button">Load More</button>
      </div>
    </section>
  </div>
</div>

<!-- Lightbox Preview Modal -->
<div id="previewModal" class="pm-backdrop" role="dialog" aria-modal="true">
  <div class="pm-bar">
    <div class="pm-meta">
      <div id="pmTitle" class="pm-title">Preview</div>
      <div id="pmSub" class="pm-sub"></div>
    </div>
    <div class="pm-actions">
      <a id="pmDownload" class="btn btn-sm btn-primary" href="#" download>Download</a>
      <button id="pmClose" class="btn btn-sm btn-danger" type="button">&#10005; Close (Esc)</button>
    </div>
  </div>
  <div id="pmStage" class="pm-stage"></div>
</div>

<script>
(function(){
  var workspace = document.getElementById('workspace');
  var tabBtns = document.querySelectorAll('.tab-btn');
  var btnLogout = document.getElementById('btnLogout');

  // Mirror elements
  var mirrorFsWrap = document.getElementById('mirrorFsWrap');
  var mirrorStage = document.getElementById('mirrorStage');
  var mirrorImg = document.getElementById('mirrorImg');
  var mirrorPlaceholder = document.getElementById('mirrorPlaceholder');
  var badgeMirror = document.getElementById('badgeMirror');
  var badgeTouch = document.getElementById('badgeTouch');
  var btnFullscreen = document.getElementById('btnFullscreen');
  var btnExitFs = document.getElementById('btnExitFs');
  var btnReconnect = document.getElementById('btnReconnect');
  var btnBack = document.getElementById('btnBack');
  var btnHome = document.getElementById('btnHome');
  var btnRecents = document.getElementById('btnRecents');
  var scrollSens = document.getElementById('scrollSens');
  var scrollSensVal = document.getElementById('scrollSensVal');
  var inputNotice = document.getElementById('inputNotice');

  // File share elements
  var dropzone = document.getElementById('dropzone');
  var fileInput = document.getElementById('fileInput');
  var progressBox = document.getElementById('progressBox');
  var progName = document.getElementById('progName');
  var progMeta = document.getElementById('progMeta');
  var barFill = document.getElementById('barFill');
  var uploadHistory = document.getElementById('uploadHistory');
  var sharedList = document.getElementById('sharedList');
  var queueSubtitle = document.getElementById('queueSubtitle');
  var btnRefresh = document.getElementById('btnRefresh');
  var btnClear = document.getElementById('btnClear');

  // Browse Phone elements
  var browseCategories = document.getElementById('browseCategories');
  var browseShortcuts = document.getElementById('browseShortcuts');
  var browsePathText = document.getElementById('browsePathText');
  var browseFilter = document.getElementById('browseFilter');
  var browseList = document.getElementById('browseList');
  var btnBrowseView = document.getElementById('btnBrowseView');
  var btnBrowseUp = document.getElementById('btnBrowseUp');
  var btnBrowseRefresh = document.getElementById('btnBrowseRefresh');
  var loadMoreWrap = document.getElementById('loadMoreWrap');
  var btnLoadMore = document.getElementById('btnLoadMore');
  var previewModal = document.getElementById('previewModal');
  var pmTitle = document.getElementById('pmTitle');
  var pmSub = document.getElementById('pmSub');
  var pmDownload = document.getElementById('pmDownload');
  var pmClose = document.getElementById('pmClose');
  var pmStage = document.getElementById('pmStage');

  var mirrorLive = false;
  var streamAttached = false;
  var pointerStart = null;
  var lastWheelMs = 0;
  var noticeTimer = null;
  var uploadQueue = [];
  var isUploading = false;
  var currentBrowsePath = 'Download';
  var parentBrowsePath = '';
  var browseHasParent = true;
  var browseEntriesCache = [];
  var browseLoadedOnce = false;
  var activeCategory = null;
  var categoryHasMore = false;
  var categoryLoading = false;

  // Load persisted scroll sensitivity (default 2.0x)
  var savedSens = 2.0;
  try {
    var rawSens = parseFloat(localStorage.getItem('pp_scroll_sens'));
    if (!isNaN(rawSens) && rawSens >= 0.5 && rawSens <= 4.0) {
      savedSens = rawSens;
    }
  } catch (e) {}
  scrollSens.value = savedSens.toFixed(1);
  scrollSensVal.textContent = savedSens.toFixed(1) + 'x';

  scrollSens.addEventListener('input', function(){
    var v = parseFloat(scrollSens.value);
    if (isNaN(v)) v = 2.0;
    scrollSensVal.textContent = v.toFixed(1) + 'x';
    try { localStorage.setItem('pp_scroll_sens', v.toFixed(1)); } catch (e) {}
  });

  // View mode tabs
  for (var t = 0; t < tabBtns.length; t++) {
    tabBtns[t].addEventListener('click', function(){
      var mode = this.getAttribute('data-mode');
      for (var k = 0; k < tabBtns.length; k++) {
        tabBtns[k].classList.remove('active');
      }
      this.classList.add('active');
      workspace.classList.remove('mode-mirror', 'mode-files', 'mode-browse');
      if (mode === 'mirror') workspace.classList.add('mode-mirror');
      if (mode === 'files') workspace.classList.add('mode-files');
      if (mode === 'browse') {
        workspace.classList.add('mode-browse');
        if (!browseLoadedOnce) {
          browseLoadedOnce = true;
          loadBrowseFolder(currentBrowsePath);
        }
      }
    });
  }

  // Fullscreen controls
  btnFullscreen.addEventListener('click', function(){
    if (mirrorFsWrap.requestFullscreen) {
      mirrorFsWrap.requestFullscreen();
    } else if (mirrorFsWrap.webkitRequestFullscreen) {
      mirrorFsWrap.webkitRequestFullscreen();
    }
  });

  btnExitFs.addEventListener('click', function(){
    if (document.exitFullscreen) {
      document.exitFullscreen();
    } else if (document.webkitExitFullscreen) {
      document.webkitExitFullscreen();
    }
  });

  function showNotice(msg) {
    inputNotice.textContent = msg;
    inputNotice.classList.add('show');
    if (noticeTimer) clearTimeout(noticeTimer);
    noticeTimer = setTimeout(function(){
      inputNotice.classList.remove('show');
    }, 3500);
  }

  function attachStream() {
    streamAttached = true;
    mirrorImg.src = '/api/mirror/stream?t=' + Date.now();
    mirrorImg.classList.add('live');
    mirrorPlaceholder.style.display = 'none';
  }

  function detachStream() {
    streamAttached = false;
    mirrorImg.classList.remove('live');
    mirrorImg.removeAttribute('src');
    mirrorPlaceholder.style.display = 'block';
  }

  mirrorImg.addEventListener('error', function(){
    if (streamAttached) {
      streamAttached = false;
      mirrorImg.classList.remove('live');
      mirrorPlaceholder.style.display = 'block';
    }
  });

  btnReconnect.addEventListener('click', function(){
    pollMirrorStatus(true);
  });

  function pollMirrorStatus(forceReconnect) {
    fetch('/api/mirror/status', {cache: 'no-store'})
      .then(function(r){
        if (r.status === 401) { window.location.reload(); return null; }
        return r.json();
      })
      .then(function(data){
        if (!data || !data.ok) return;
        mirrorLive = !!data.mirroring;
        if (mirrorLive) {
          badgeMirror.className = 'pill';
          badgeMirror.innerHTML = '<span class="dot"></span>MIRROR LIVE';
          if (!streamAttached || forceReconnect) {
            attachStream();
          }
        } else {
          badgeMirror.className = 'pill pill-off';
          badgeMirror.innerHTML = '<span class="dot"></span>MIRROR OFF';
          if (streamAttached) {
            detachStream();
          }
        }
        if (data.accessibilityEnabled) {
          badgeTouch.className = 'pill';
          badgeTouch.innerHTML = '<span class="dot"></span>TOUCH READY';
        } else {
          badgeTouch.className = 'pill pill-warn';
          badgeTouch.innerHTML = '<span class="dot"></span>TOUCH OFF';
        }
      }).catch(function(){});
  }

  function sendMirrorInput(payload) {
    fetch('/api/mirror/input', {
      method: 'POST',
      headers: {'Content-Type': 'application/json'},
      body: JSON.stringify(payload)
    }).then(function(r){
      if (r.status === 401) { window.location.reload(); return null; }
      return r.json();
    }).then(function(data){
      if (data && !data.ok && data.error) {
        showNotice(data.error);
      }
    }).catch(function(){});
  }

  function getRenderedImageRect() {
    var rect = mirrorImg.getBoundingClientRect();
    if (rect.width <= 0 || rect.height <= 0) return null;
    var natW = mirrorImg.naturalWidth || 0;
    var natH = mirrorImg.naturalHeight || 0;
    if (natW <= 0 || natH <= 0) {
      return { left: rect.left, top: rect.top, width: rect.width, height: rect.height };
    }
    var elemRatio = rect.width / rect.height;
    var imgRatio = natW / natH;
    var drawW, drawH, offsetX, offsetY;
    if (imgRatio > elemRatio) {
      drawW = rect.width;
      drawH = rect.width / imgRatio;
      offsetX = 0;
      offsetY = (rect.height - drawH) / 2;
    } else {
      drawH = rect.height;
      drawW = rect.height * imgRatio;
      offsetX = (rect.width - drawW) / 2;
      offsetY = 0;
    }
    return {
      left: rect.left + offsetX,
      top: rect.top + offsetY,
      width: drawW,
      height: drawH
    };
  }

  function getNormCoords(clientX, clientY, allowClampOutside) {
    var r = getRenderedImageRect();
    if (!r || r.width <= 0 || r.height <= 0) return null;
    var x = (clientX - r.left) / r.width;
    var y = (clientY - r.top) / r.height;
    if (!allowClampOutside && (x < 0 || x > 1 || y < 0 || y > 1)) {
      return null;
    }
    return {
      x: Math.max(0, Math.min(1, x)),
      y: Math.max(0, Math.min(1, y))
    };
  }

  function spawnRipple(clientX, clientY, isLongPress) {
    var stageRect = mirrorStage.getBoundingClientRect();
    var r = document.createElement('div');
    r.className = isLongPress ? 'ripple long' : 'ripple';
    r.style.left = (clientX - stageRect.left) + 'px';
    r.style.top = (clientY - stageRect.top) + 'px';
    mirrorStage.appendChild(r);
    setTimeout(function(){
      if (r.parentNode) r.parentNode.removeChild(r);
    }, isLongPress ? 620 : 400);
  }

  mirrorStage.addEventListener('contextmenu', function(e){
    e.preventDefault();
    if (!mirrorLive) return;
    var pos = getNormCoords(e.clientX, e.clientY, false);
    if (!pos) return;
    spawnRipple(e.clientX, e.clientY, true);
    sendMirrorInput({type: 'longpress', x: pos.x, y: pos.y});
  });

  mirrorImg.addEventListener('pointerdown', function(e){
    if (!mirrorLive) return;
    if (e.pointerType === 'mouse' && e.button !== 0) return;
    e.preventDefault();
    var pos = getNormCoords(e.clientX, e.clientY, false);
    if (!pos) return;
    pointerStart = {
      x: pos.x,
      y: pos.y,
      clientX: e.clientX,
      clientY: e.clientY,
      time: Date.now()
    };
    if (mirrorImg.setPointerCapture) {
      try { mirrorImg.setPointerCapture(e.pointerId); } catch (err) {}
    }
  });

  mirrorImg.addEventListener('pointerup', function(e){
    if (!pointerStart) return;
    e.preventDefault();
    var start = pointerStart;
    pointerStart = null;
    var end = getNormCoords(e.clientX, e.clientY, true);
    if (!end) return;

    var dxPx = e.clientX - start.clientX;
    var dyPx = e.clientY - start.clientY;
    var dist = Math.sqrt(dxPx * dxPx + dyPx * dyPx);
    var elapsed = Date.now() - start.time;

    if (dist < 10) {
      if (elapsed > 500) {
        spawnRipple(e.clientX, e.clientY, true);
        sendMirrorInput({type: 'longpress', x: start.x, y: start.y});
      } else {
        spawnRipple(e.clientX, e.clientY, false);
        sendMirrorInput({type: 'tap', x: start.x, y: start.y});
      }
    } else {
      var duration = Math.max(120, Math.min(600, elapsed));
      sendMirrorInput({
        type: 'swipe',
        x1: start.x,
        y1: start.y,
        x2: end.x,
        y2: end.y,
        duration: duration
      });
    }
  });

  mirrorImg.addEventListener('pointercancel', function(){
    pointerStart = null;
  });

  // Dynamic sensitivity mouse wheel scrolling (150ms throttle)
  mirrorStage.addEventListener('wheel', function(e){
    if (!mirrorLive) return;
    e.preventDefault();
    var now = Date.now();
    if (now - lastWheelMs < 150) return;
    lastWheelMs = now;

    var sens = parseFloat(scrollSens.value);
    if (isNaN(sens)) sens = 2.0;
    var span = Math.min(0.70, Math.max(0.10, sens * 0.20));
    var dur = Math.round(260 - ((sens - 0.5) / 3.5) * 80);
    dur = Math.max(180, Math.min(260, dur));

    var half = span / 2;
    if (e.deltaY > 0) {
      sendMirrorInput({type: 'swipe', x1: 0.5, y1: 0.5 + half, x2: 0.5, y2: 0.5 - half, duration: dur});
    } else if (e.deltaY < 0) {
      sendMirrorInput({type: 'swipe', x1: 0.5, y1: 0.5 - half, x2: 0.5, y2: 0.5 + half, duration: dur});
    }
  }, {passive: false});

  btnBack.addEventListener('click', function(){ sendMirrorInput({type: 'action', action: 'back'}); });
  btnHome.addEventListener('click', function(){ sendMirrorInput({type: 'action', action: 'home'}); });
  btnRecents.addEventListener('click', function(){ sendMirrorInput({type: 'action', action: 'recents'}); });

  // Helpers
  function fmtBytes(b) {
    if (b < 0) return 'Unknown';
    if (b >= 1073741824) return (b / 1073741824).toFixed(2) + ' GB';
    if (b >= 1048576) return (b / 1048576).toFixed(2) + ' MB';
    if (b >= 1024) return (b / 1024).toFixed(1) + ' KB';
    return b + ' B';
  }

  function fmtDate(ms) {
    if (!ms) return '';
    try {
      var d = new Date(ms);
      return d.toLocaleDateString() + ' ' + d.toLocaleTimeString([], {hour: '2-digit', minute: '2-digit'});
    } catch (e) { return ''; }
  }

  function esc(str) {
    return String(str).replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;');
  }

  // Browse Phone Logic (Google Files-style Grid/List + Lightbox Preview)
  var browseViewMode = 'grid';
  try {
    var savedView = localStorage.getItem('pp_browse_view');
    if (savedView === 'list' || savedView === 'grid') browseViewMode = savedView;
  } catch (e) {}

  function syncBrowseViewUi() {
    if (browseViewMode === 'grid') {
      browseList.classList.add('view-grid');
      btnBrowseView.innerHTML = '&#9776; List View';
    } else {
      browseList.classList.remove('view-grid');
      btnBrowseView.innerHTML = '&#9638; Grid View';
    }
  }
  syncBrowseViewUi();

  btnBrowseView.addEventListener('click', function(){
    browseViewMode = (browseViewMode === 'grid') ? 'list' : 'grid';
    try { localStorage.setItem('pp_browse_view', browseViewMode); } catch (e) {}
    syncBrowseViewUi();
    renderBrowseEntries();
  });

  function openPreviewModal(item) {
    if (!item || !item.path) return;
    var viewUrl = '/api/files/view?path=' + encodeURIComponent(item.path);
    var dlUrl = '/api/files/download?path=' + encodeURIComponent(item.path);
    pmTitle.textContent = item.name;
    pmSub.textContent = item.sizeText + (item.modified ? ' • ' + fmtDate(item.modified) : '');
    pmDownload.href = dlUrl;

    if (item.kind === 'image') {
      pmStage.innerHTML = '<img class="pm-img" src="' + viewUrl + '" alt="' + esc(item.name) + '">';
    } else if (item.kind === 'video') {
      pmStage.innerHTML = '<video class="pm-video" controls autoplay playsinline src="' + viewUrl + '"></video>';
    } else if (item.kind === 'pdf') {
      pmStage.innerHTML = '<iframe class="pm-pdf" src="' + viewUrl + '" title="' + esc(item.name) + '"></iframe>';
    } else {
      return;
    }
    previewModal.classList.add('open');
  }

  function closePreviewModal() {
    previewModal.classList.remove('open');
    pmStage.innerHTML = '';
  }

  pmClose.addEventListener('click', closePreviewModal);
  previewModal.addEventListener('click', function(e){
    if (e.target === previewModal || e.target === pmStage) {
      closePreviewModal();
    }
  });
  document.addEventListener('keydown', function(e){
    if (e.key === 'Escape' && previewModal.classList.contains('open')) {
      closePreviewModal();
    }
  });

  function renderShortcuts(shortcuts, activePath) {
    if (!shortcuts || !shortcuts.length) return;
    var html = '';
    for (var i = 0; i < shortcuts.length; i++) {
      var sc = shortcuts[i];
      var isAct = (sc.path === activePath);
      html += '<button class="chip' + (isAct ? ' active' : '') + '" type="button" data-sc="' + esc(sc.path) + '">' + esc(sc.label) + '</button>';
    }
    browseShortcuts.innerHTML = html;
  }

  function thumbUrlFor(e) {
    return '/api/files/thumb?path=' + encodeURIComponent(e.path) + '&v=' + (e.modified || 0);
  }

  function renderBrowseEntries() {
    var q = (browseFilter.value || '').trim().toLowerCase();
    var filtered = [];
    for (var i = 0; i < browseEntriesCache.length; i++) {
      var item = browseEntriesCache[i];
      if (!q || item.name.toLowerCase().indexOf(q) !== -1) {
        filtered.push(item);
      }
    }
    if (filtered.length === 0) {
      browseList.classList.remove('view-grid');
      browseList.innerHTML = '<div class="empty">No matching files or folders here.</div>';
      return;
    }
    syncBrowseViewUi();

    var html = '';
    if (browseViewMode === 'grid') {
      for (var g = 0; g < filtered.length; g++) {
        var e = filtered[g];
        var extLabel = esc((e.ext || 'FILE').slice(0, 6).toUpperCase());
        var thumbHtml = '';
        if (e.isDir) {
          thumbHtml = '<div class="gf-fallback"><div class="gf-folder-ico">&#128193;</div><span>Folder</span></div>';
        } else if (e.hasThumb) {
          thumbHtml = '<img class="gf-img" loading="lazy" src="' + thumbUrlFor(e) + '" alt="">' +
            '<div class="gf-fallback" style="display:none"><div class="gf-ext-ico">' + extLabel + '</div></div>';
          if (e.kind === 'video') {
            thumbHtml += '<div class="gf-play-badge">&#9654;</div><span class="gf-corner-badge gf-badge-vid">VIDEO</span>';
          } else if (e.kind === 'pdf') {
            thumbHtml += '<span class="gf-corner-badge gf-badge-pdf">PDF</span>';
          }
        } else {
          thumbHtml = '<div class="gf-fallback"><div class="gf-ext-ico">' + extLabel + '</div></div>';
        }

        if (e.isDir) {
          html +=
            '<div class="gf-card" data-open-dir="' + esc(e.path) + '">' +
              '<div class="gf-thumb">' + thumbHtml + '</div>' +
              '<div class="gf-body">' +
                '<div class="gf-name" title="' + esc(e.name) + '">' + esc(e.name) + '</div>' +
                '<div class="gf-foot">' +
                  '<span class="gf-size">Folder</span>' +
                  '<span class="gf-dl">Open</span>' +
                '</div>' +
              '</div>' +
            '</div>';
        } else {
          var previewAttr = e.hasThumb ? (' data-preview-idx="' + g + '"') : '';
          var folderTagHtml = e.folderName ? ('<span class="gf-folder-tag" title="' + esc(e.folderName) + '">' + esc(e.folderName) + '</span>') : '';
          html +=
            '<div class="gf-card"' + previewAttr + '>' +
              '<div class="gf-thumb">' + thumbHtml + '</div>' +
              '<div class="gf-body">' +
                '<div class="gf-name" title="' + esc(e.name) + '">' + esc(e.name) + '</div>' +
                folderTagHtml +
                '<div class="gf-foot">' +
                  '<span class="gf-size">' + esc(e.sizeText) + '</span>' +
                  '<a class="gf-dl" data-no-preview="1" href="/api/files/download?path=' + encodeURIComponent(e.path) + '" download>Download</a>' +
                '</div>' +
              '</div>' +
            '</div>';
        }
      }
    } else {
      for (var j = 0; j < filtered.length; j++) {
        var f = filtered[j];
        var meta = f.sizeText + (f.folderName ? ' • ' + f.folderName : '') + (f.modified ? ' • ' + fmtDate(f.modified) : '');
        var leading = '';
        if (f.isDir) {
          leading = '<span class="file-badge badge-dir">DIR</span>';
        } else if (f.hasThumb) {
          leading = '<img class="list-thumb" loading="lazy" src="' + thumbUrlFor(f) + '" alt="">';
        } else {
          var cls = f.kind === 'pdf' ? 'badge-pdf' : 'badge-file';
          leading = '<span class="file-badge ' + cls + '">' + esc((f.ext || 'FILE').slice(0, 5)) + '</span>';
        }

        if (f.isDir) {
          html +=
            '<div class="item item-click" data-open-dir="' + esc(f.path) + '">' +
              '<div class="item-left">' +
                leading +
                '<div class="item-info">' +
                  '<div class="item-name" title="' + esc(f.name) + '">' + esc(f.name) + '</div>' +
                  '<div class="item-meta">' + esc(meta) + '</div>' +
                '</div>' +
              '</div>' +
              '<div class="item-actions">' +
                '<button class="btn btn-sm" type="button" data-open-dir="' + esc(f.path) + '">Open</button>' +
              '</div>' +
            '</div>';
        } else {
          var rowPreviewAttr = f.hasThumb ? (' data-preview-idx="' + j + '"') : '';
          var rowClickCls = f.hasThumb ? ' item-click' : '';
          html +=
            '<div class="item' + rowClickCls + '"' + rowPreviewAttr + '>' +
              '<div class="item-left">' +
                leading +
                '<div class="item-info">' +
                  '<div class="item-name" title="' + esc(f.name) + '">' + esc(f.name) + '</div>' +
                  '<div class="item-meta">' + esc(meta) + '</div>' +
                '</div>' +
              '</div>' +
              '<div class="item-actions">' +
                (f.hasThumb ? '<button class="btn btn-sm" type="button" data-preview-idx="' + j + '">Preview</button>' : '') +
                '<a class="btn btn-sm btn-primary" data-no-preview="1" href="/api/files/download?path=' + encodeURIComponent(f.path) + '" download>Download</a>' +
              '</div>' +
            '</div>';
        }
      }
    }
    browseList._renderedEntries = filtered;
    browseList.innerHTML = html;
  }

  function setActiveCategoryUi(cat) {
    var btns = browseCategories.querySelectorAll('.cat-btn');
    for (var i = 0; i < btns.length; i++) {
      if (cat && btns[i].getAttribute('data-cat') === cat) {
        btns[i].classList.add('active');
      } else {
        btns[i].classList.remove('active');
      }
    }
  }

  function updateLoadMoreUi() {
    if (activeCategory && categoryHasMore) {
      loadMoreWrap.classList.add('show');
      btnLoadMore.disabled = categoryLoading;
      btnLoadMore.textContent = categoryLoading ? 'Loading...' : 'Load More';
    } else {
      loadMoreWrap.classList.remove('show');
    }
  }

  function categoryTitle(cat) {
    if (cat === 'photos') return 'Category: All Photos';
    if (cat === 'videos') return 'Category: All Videos';
    if (cat === 'documents') return 'Category: All Documents';
    if (cat === 'apks') return 'Category: All APKs';
    return 'Category';
  }

  function loadBrowseCategory(cat, append) {
    if (categoryLoading) return;
    activeCategory = cat;
    categoryLoading = true;
    setActiveCategoryUi(cat);
    var offset = append ? browseEntriesCache.length : 0;
    if (!append) {
      categoryHasMore = false;
      browseEntriesCache = [];
      browseFilter.value = '';
      browseList.classList.remove('view-grid');
      browseList.innerHTML = '<div class="empty">Loading ' + esc(cat) + '...</div>';
    }
    updateLoadMoreUi();
    btnBrowseUp.disabled = true;

    fetch('/api/files/category?type=' + encodeURIComponent(cat) + '&limit=200&offset=' + offset, {cache: 'no-store'})
      .then(function(r){
        if (r.status === 401) { window.location.reload(); return null; }
        return r.json();
      })
      .then(function(data){
        categoryLoading = false;
        if (!data) return;
        if (data.shortcuts) {
          renderShortcuts(data.shortcuts, '__none__');
        }
        if (data.permissionMissing) {
          browsePathText.textContent = categoryTitle(cat);
          browseEntriesCache = [];
          categoryHasMore = false;
          updateLoadMoreUi();
          browseList.innerHTML = '<div class="perm-box"><strong>All Files Access Required</strong><br>Open Pro Prince on your phone and tap <em>Grant All Files Access (Browse Phone)</em>, then click Refresh here.</div>';
          return;
        }
        if (!data.ok) {
          if (!append) {
            browseEntriesCache = [];
            browseList.innerHTML = '<div class="empty">' + esc(data.error || 'Unable to load category') + '</div>';
          }
          categoryHasMore = false;
          updateLoadMoreUi();
          return;
        }
        var incoming = data.entries || [];
        if (append) {
          for (var i = 0; i < incoming.length; i++) {
            browseEntriesCache.push(incoming[i]);
          }
        } else {
          browseEntriesCache = incoming;
        }
        categoryHasMore = !!data.hasMore;
        browsePathText.textContent = categoryTitle(cat) + ' (' + browseEntriesCache.length + (categoryHasMore ? '+' : '') + ' items)';
        renderBrowseEntries();
        updateLoadMoreUi();
      }).catch(function(){
        categoryLoading = false;
        updateLoadMoreUi();
        if (!append) {
          browseList.innerHTML = '<div class="empty">Connection error while loading category.</div>';
        }
      });
  }

  function loadBrowseFolder(relPath) {
    activeCategory = null;
    categoryHasMore = false;
    categoryLoading = false;
    setActiveCategoryUi(null);
    updateLoadMoreUi();
    browseList.classList.remove('view-grid');
    browseList.innerHTML = '<div class="empty">Loading folder...</div>';
    fetch('/api/files/list?path=' + encodeURIComponent(relPath || ''), {cache: 'no-store'})
      .then(function(r){
        if (r.status === 401) { window.location.reload(); return null; }
        return r.json();
      })
      .then(function(data){
        if (!data) return;
        if (data.shortcuts) {
          renderShortcuts(data.shortcuts, data.ok ? data.currentPath : relPath);
        }
        if (data.permissionMissing) {
          browsePathText.textContent = '/storage/emulated/0';
          browseEntriesCache = [];
          browseList.innerHTML = '<div class="perm-box"><strong>All Files Access Required</strong><br>Open Pro Prince on your phone and tap <em>Grant All Files Access (Browse Phone)</em>, then click Refresh here.</div>';
          return;
        }
        if (!data.ok) {
          browseEntriesCache = [];
          browseList.innerHTML = '<div class="empty">' + esc(data.error || 'Unable to open folder') + '</div>';
          return;
        }
        currentBrowsePath = data.currentPath || '';
        parentBrowsePath = data.parentPath || '';
        browseHasParent = !!data.hasParent;
        btnBrowseUp.disabled = !browseHasParent;
        browsePathText.textContent = '/storage/emulated/0' + (currentBrowsePath ? '/' + currentBrowsePath : '');
        browseFilter.value = '';
        browseEntriesCache = data.entries || [];
        renderBrowseEntries();
      }).catch(function(){
        browseList.innerHTML = '<div class="empty">Connection error while loading folder.</div>';
      });
  }

  browseCategories.addEventListener('click', function(e){
    var el = e.target;
    while (el && el !== browseCategories) {
      if (el.getAttribute && el.hasAttribute('data-cat')) {
        loadBrowseCategory(el.getAttribute('data-cat'), false);
        return;
      }
      el = el.parentNode;
    }
  });

  btnLoadMore.addEventListener('click', function(){
    if (activeCategory && categoryHasMore && !categoryLoading) {
      loadBrowseCategory(activeCategory, true);
    }
  });

  browseShortcuts.addEventListener('click', function(e){
    var btn = e.target;
    if (btn && btn.getAttribute && btn.hasAttribute('data-sc')) {
      loadBrowseFolder(btn.getAttribute('data-sc'));
    }
  });

  browseList.addEventListener('error', function(e){
    var t = e.target;
    if (t && t.tagName === 'IMG') {
      t.style.display = 'none';
      if (t.nextElementSibling && t.nextElementSibling.classList && t.nextElementSibling.classList.contains('gf-fallback')) {
        t.nextElementSibling.style.display = 'flex';
      }
    }
  }, true);

  browseList.addEventListener('click', function(e){
    var el = e.target;
    while (el && el !== browseList) {
      if (el.getAttribute && el.hasAttribute('data-no-preview')) {
        return;
      }
      if (el.getAttribute && el.hasAttribute('data-open-dir')) {
        loadBrowseFolder(el.getAttribute('data-open-dir'));
        return;
      }
      if (el.getAttribute && el.hasAttribute('data-preview-idx')) {
        var idx = parseInt(el.getAttribute('data-preview-idx'), 10);
        var list = browseList._renderedEntries || [];
        if (!isNaN(idx) && list[idx]) {
          openPreviewModal(list[idx]);
        }
        return;
      }
      el = el.parentNode;
    }
  });

  browseFilter.addEventListener('input', renderBrowseEntries);
  btnBrowseUp.addEventListener('click', function(){
    if (browseHasParent) loadBrowseFolder(parentBrowsePath);
  });
  btnBrowseRefresh.addEventListener('click', function(){
    if (activeCategory) {
      loadBrowseCategory(activeCategory, false);
    } else {
      loadBrowseFolder(currentBrowsePath);
    }
  });

  // File Share Upload & Queue Logic
  dropzone.addEventListener('click', function(){ fileInput.click(); });
  dropzone.addEventListener('keydown', function(e){
    if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); fileInput.click(); }
  });
  dropzone.addEventListener('dragover', function(e){
    e.preventDefault();
    dropzone.classList.add('dragover');
  });
  dropzone.addEventListener('dragleave', function(){
    dropzone.classList.remove('dragover');
  });
  dropzone.addEventListener('drop', function(e){
    e.preventDefault();
    dropzone.classList.remove('dragover');
    if (e.dataTransfer && e.dataTransfer.files && e.dataTransfer.files.length) {
      enqueueFiles(e.dataTransfer.files);
    }
  });
  fileInput.addEventListener('change', function(){
    if (fileInput.files && fileInput.files.length) {
      enqueueFiles(fileInput.files);
      fileInput.value = '';
    }
  });

  function enqueueFiles(fileList) {
    for (var i = 0; i < fileList.length; i++) {
      uploadQueue.push(fileList[i]);
    }
    if (!isUploading) processUploadQueue();
  }

  function processUploadQueue() {
    if (uploadQueue.length === 0) {
      isUploading = false;
      setTimeout(function(){
        if (!isUploading) progressBox.classList.remove('active');
      }, 1200);
      return;
    }
    isUploading = true;
    var file = uploadQueue.shift();
    var remaining = uploadQueue.length;
    progressBox.classList.add('active');
    progName.textContent = file.name + (remaining > 0 ? ' (+' + remaining + ' queued)' : '');
    progMeta.textContent = '0%';
    barFill.style.width = '0%';

    var startTime = Date.now();
    var xhr = new XMLHttpRequest();
    xhr.open('POST', '/api/upload?name=' + encodeURIComponent(file.name), true);
    xhr.setRequestHeader('Content-Type', file.type || 'application/octet-stream');
    xhr.setRequestHeader('X-File-Name', encodeURIComponent(file.name));

    xhr.upload.onprogress = function(ev) {
      if (ev.lengthComputable && ev.total > 0) {
        var pct = Math.min(100, Math.round((ev.loaded / ev.total) * 100));
        var elapsedSec = Math.max(0.1, (Date.now() - startTime) / 1000);
        var speed = ev.loaded / elapsedSec;
        barFill.style.width = pct + '%';
        progMeta.textContent = pct + '% • ' + fmtBytes(speed) + '/s';
      }
    };

    xhr.onload = function() {
      if (xhr.status === 401) {
        window.location.reload();
        return;
      }
      var ok = false;
      var msg = 'Saved to Downloads/ProPrince/';
      try {
        var resp = JSON.parse(xhr.responseText);
        ok = !!(resp && resp.ok);
        if (!ok && resp && resp.error) msg = resp.error;
      } catch (e) {
        ok = xhr.status >= 200 && xhr.status < 300;
        if (!ok) msg = 'Upload failed (HTTP ' + xhr.status + ')';
      }
      addHistoryRow(file.name, file.size, ok, msg);
      barFill.style.width = '100%';
      processUploadQueue();
    };

    xhr.onerror = function() {
      addHistoryRow(file.name, file.size, false, 'Network error');
      processUploadQueue();
    };

    xhr.send(file);
  }

  function addHistoryRow(name, size, ok, msg) {
    var div = document.createElement('div');
    div.className = 'item';
    div.innerHTML =
      '<div class="item-info">' +
        '<div class="item-name" title="' + esc(name) + '">' + esc(name) + '</div>' +
        '<div class="item-meta">' + fmtBytes(size) + ' • ' + esc(msg) + '</div>' +
      '</div>' +
      '<span class="' + (ok ? 'ok-tag' : 'err-tag') + '">' + (ok ? 'SAVED' : 'FAILED') + '</span>';
    uploadHistory.insertBefore(div, uploadHistory.firstChild);
  }

  function loadSharedFiles() {
    fetch('/api/files', {cache: 'no-store'})
      .then(function(r){
        if (r.status === 401) { window.location.reload(); return null; }
        return r.json();
      })
      .then(function(data){
        if (!data || !data.ok) return;
        var files = data.files || [];
        queueSubtitle.textContent = files.length + (files.length === 1 ? ' file ready' : ' files ready') + ' • Auto-refreshes every 3s';
        if (files.length === 0) {
          sharedList.innerHTML = '<div class="empty">No files shared from phone yet.<br>Use <strong>Share &rarr; Pro Prince</strong> from any app or switch to the <strong>Browse Phone</strong> tab.</div>';
          return;
        }
        var html = '';
        for (var i = 0; i < files.length; i++) {
          var f = files[i];
          html +=
            '<div class="item">' +
              '<div class="item-info">' +
                '<div class="item-name" title="' + esc(f.name) + '">' + esc(f.name) + '</div>' +
                '<div class="item-meta">' + esc(f.sizeText) + '</div>' +
              '</div>' +
              '<div class="item-actions">' +
                '<a class="btn btn-sm btn-primary" href="/api/download/' + encodeURIComponent(f.id) + '" download>Download</a>' +
                '<button class="btn btn-sm" type="button" data-remove="' + esc(f.id) + '" title="Remove">&times;</button>' +
              '</div>' +
            '</div>';
        }
        sharedList.innerHTML = html;
      }).catch(function(){});
  }

  sharedList.addEventListener('click', function(e){
    var target = e.target;
    if (target && target.getAttribute && target.getAttribute('data-remove')) {
      var id = target.getAttribute('data-remove');
      fetch('/api/remove?id=' + encodeURIComponent(id), {method: 'POST'})
        .then(function(){ loadSharedFiles(); });
    }
  });

  btnRefresh.addEventListener('click', loadSharedFiles);

  btnClear.addEventListener('click', function(){
    fetch('/api/clear', {method: 'POST'})
      .then(function(r){
        if (r.status === 401) { window.location.reload(); return; }
        loadSharedFiles();
      });
  });

  btnLogout.addEventListener('click', function(){
    fetch('/api/logout', {method: 'POST'}).then(function(){ window.location.reload(); });
  });

  pollMirrorStatus(false);
  loadSharedFiles();
  setInterval(function(){ pollMirrorStatus(false); }, 2500);
  setInterval(loadSharedFiles, 3000);
})();
</script>
</body>
</html>
        """.trimIndent()
    }
}
