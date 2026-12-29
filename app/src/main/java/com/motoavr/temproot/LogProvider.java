package com.motoavr.temproot;

import android.content.ContentProvider;
import android.content.ContentValues;
import android.content.Context;
import android.database.Cursor;
import android.database.MatrixCursor;
import android.net.Uri;
import android.os.ParcelFileDescriptor;
import android.provider.OpenableColumns;

import java.io.File;
import java.io.FileNotFoundException;

/**
 * Read-only ContentProvider that exposes exactly one file — the shared log
 * attachment in the app's cache dir — so "Share logs" can send a real .txt
 * file through ACTION_SEND without FileUriExposedException and without any
 * AndroidX/FileProvider dependency.
 */
public class LogProvider extends ContentProvider {

    public static final String AUTHORITY = "com.motoavr.temproot.logs";
    public static final String FILE_NAME = "avr-temp-root-log.txt";
    public static final String DISPLAY_NAME = "Avr-Temp-Root-log.txt";

    public static Uri logUri() {
        return Uri.parse("content://" + AUTHORITY + "/" + FILE_NAME);
    }

    private File logFile() {
        Context ctx = getContext();
        if (ctx == null) return null;
        return new File(new File(ctx.getCacheDir(), "logs"), FILE_NAME);
    }

    @Override
    public boolean onCreate() {
        return true;
    }

    @Override
    public ParcelFileDescriptor openFile(Uri uri, String mode) throws FileNotFoundException {
        if (uri == null || !FILE_NAME.equals(uri.getLastPathSegment())) {
            throw new FileNotFoundException("unknown log uri: " + uri);
        }
        if (!"r".equals(mode)) {
            throw new FileNotFoundException("log provider is read-only");
        }
        File f = logFile();
        if (f == null || !f.isFile()) {
            throw new FileNotFoundException("log file not prepared");
        }
        return ParcelFileDescriptor.open(f, ParcelFileDescriptor.MODE_READ_ONLY);
    }

    @Override
    public Cursor query(Uri uri, String[] projection, String selection,
                        String[] selectionArgs, String sortOrder) {
        File f = logFile();
        if (f == null || !f.isFile()) return null;
        if (uri != null && !FILE_NAME.equals(uri.getLastPathSegment())) return null;
        String[] cols = projection != null && projection.length > 0
                ? projection
                : new String[]{OpenableColumns.DISPLAY_NAME, OpenableColumns.SIZE};
        MatrixCursor c = new MatrixCursor(cols, 1);
        Object[] row = new Object[cols.length];
        for (int i = 0; i < cols.length; i++) {
            if (OpenableColumns.DISPLAY_NAME.equals(cols[i])) row[i] = DISPLAY_NAME;
            else if (OpenableColumns.SIZE.equals(cols[i])) row[i] = f.length();
            else row[i] = null;
        }
        c.addRow(row);
        return c;
    }

    @Override
    public String getType(Uri uri) {
        return "text/plain";
    }

    @Override
    public Uri insert(Uri uri, ContentValues values) {
        return null;
    }

    @Override
    public int delete(Uri uri, String selection, String[] selectionArgs) {
        return 0;
    }

    @Override
    public int update(Uri uri, ContentValues values, String selection, String[] selectionArgs) {
        return 0;
    }
}
