package com.zipzapper.app



import android.content.Context

import android.media.MediaRecorder

import android.os.Build

import java.io.File



class VoiceRecordHelper(private val context: Context) {



    private var recorder: MediaRecorder? = null

    private var outputFile: File? = null



    fun isRecording(): Boolean = recorder != null



    @Throws(Exception::class)

    fun start(): File {

        cancel()

        val file = File(context.cacheDir, "zz_voice_${System.currentTimeMillis()}.m4a")

        val mr = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {

            MediaRecorder(context)

        } else {

            @Suppress("DEPRECATION")

            MediaRecorder()

        }

        mr.setAudioSource(MediaRecorder.AudioSource.MIC)

        mr.setOutputFormat(MediaRecorder.OutputFormat.MPEG_4)

        mr.setAudioEncoder(MediaRecorder.AudioEncoder.AAC)

        mr.setAudioSamplingRate(44_100)

        mr.setAudioEncodingBitRate(96_000)

        mr.setOutputFile(file.absolutePath)

        mr.prepare()

        mr.start()

        recorder = mr

        outputFile = file

        return file

    }



    fun stop(): File? {

        val r = recorder ?: return outputFile

        recorder = null

        try {

            r.stop()

        } catch (_: Exception) {

            outputFile?.delete()

            outputFile = null

            try { r.release() } catch (_: Exception) {}

            return null

        }

        try { r.release() } catch (_: Exception) {}

        return outputFile

    }



    fun cancel() {

        val r = recorder

        recorder = null

        if (r != null) {

            try { r.stop() } catch (_: Exception) {}

            try { r.release() } catch (_: Exception) {}

        }

        outputFile?.delete()

        outputFile = null

    }

}

