package com.ferrumsec.authenticator;

import android.database.Cursor;
import android.database.MatrixCursor;
import android.os.CancellationSignal;
import android.os.ParcelFileDescriptor;
import android.provider.DocumentsContract.Document;
import android.provider.DocumentsContract.Root;
import android.provider.DocumentsProvider;

import java.io.FileNotFoundException;
import java.io.IOException;
import java.util.concurrent.CopyOnWriteArrayList;

/**
 * A document provider that never answers — a stand-in for a network share with no connection, or
 * an app that means harm. It is in the test APK only (declared in
 * {@code androidTest/AndroidManifest.xml}), and is there for a check by hand on the emulator:
 * pick one of its two documents in an import screen and see that the screen can still be left.
 *
 * <ul>
 * <li>"stalls-on-read.json" opens at once and then never delivers a byte: the reader's end of a
 *   pipe whose other end is kept open here and never written to.</li>
 * <li>"stalls-on-open.json" never even opens: the call into this provider does not return until
 *   the caller cancels it.</li>
 * </ul>
 *
 * (What the app does with a read that stalls is tested without it, by
 * {@code ImportSizeLimitInstrumentedTest}.)
 *
 * In Java, unlike the rest of the tests: picked from the system's file picker it runs in the test
 * APK's own process, where there is no Kotlin runtime — that is in the app's APK.
 */
public class StallingDocumentsProvider extends DocumentsProvider {

    private static final String ROOT = "root";
    private static final String ON_READ = "stalls-on-read.json";
    private static final String ON_OPEN = "stalls-on-open.json";
    private static final String[] ROOT_COLUMNS = {
        Root.COLUMN_ROOT_ID, Root.COLUMN_DOCUMENT_ID, Root.COLUMN_TITLE, Root.COLUMN_FLAGS, Root.COLUMN_ICON,
    };
    private static final String[] DOCUMENT_COLUMNS = {
        Document.COLUMN_DOCUMENT_ID, Document.COLUMN_DISPLAY_NAME, Document.COLUMN_MIME_TYPE,
        Document.COLUMN_FLAGS, Document.COLUMN_SIZE, Document.COLUMN_LAST_MODIFIED,
    };

    private final CopyOnWriteArrayList<ParcelFileDescriptor> heldOpen = new CopyOnWriteArrayList<>();

    @Override
    public boolean onCreate() {
        return true;
    }

    @Override
    public Cursor queryRoots(String[] projection) {
        MatrixCursor roots = new MatrixCursor(projection != null ? projection : ROOT_COLUMNS);
        roots.newRow()
            .add(Root.COLUMN_ROOT_ID, "stalling")
            .add(Root.COLUMN_DOCUMENT_ID, ROOT)
            .add(Root.COLUMN_TITLE, "Stalling provider")
            .add(Root.COLUMN_FLAGS, 0)
            .add(Root.COLUMN_ICON, android.R.drawable.ic_dialog_alert);
        return roots;
    }

    @Override
    public Cursor queryDocument(String documentId, String[] projection) {
        MatrixCursor documents = new MatrixCursor(projection != null ? projection : DOCUMENT_COLUMNS);
        describe(documents, documentId);
        return documents;
    }

    @Override
    public Cursor queryChildDocuments(String parentDocumentId, String[] projection, String sortOrder) {
        MatrixCursor documents = new MatrixCursor(projection != null ? projection : DOCUMENT_COLUMNS);
        describe(documents, ON_READ);
        describe(documents, ON_OPEN);
        return documents;
    }

    private static void describe(MatrixCursor documents, String documentId) {
        boolean root = ROOT.equals(documentId);
        documents.newRow()
            .add(Document.COLUMN_DOCUMENT_ID, documentId)
            .add(Document.COLUMN_DISPLAY_NAME, root ? "Stalling provider" : documentId)
            .add(Document.COLUMN_MIME_TYPE, root ? Document.MIME_TYPE_DIR : "application/json")
            .add(Document.COLUMN_FLAGS, 0)
            .add(Document.COLUMN_SIZE, null)
            .add(Document.COLUMN_LAST_MODIFIED, null);
    }

    @Override
    public ParcelFileDescriptor openDocument(String documentId, String mode, CancellationSignal signal)
            throws FileNotFoundException {
        // For the check by hand: whether the platform passed the caller's signal on at all.
        android.util.Log.i("StallingProvider", "openDocument " + documentId + ", cancellation signal " + (signal != null ? "given" : "absent"));
        if (ON_OPEN.equals(documentId)) {
            // Does not return until the caller says to stop (or for a very long time).
            long until = System.nanoTime() + 600_000_000_000L;
            while (System.nanoTime() < until) {
                if (signal != null) signal.throwIfCanceled();
                try {
                    Thread.sleep(50);
                } catch (InterruptedException e) {
                    break;
                }
            }
        }
        try {
            ParcelFileDescriptor[] pipe = ParcelFileDescriptor.createPipe();
            heldOpen.add(pipe[1]); // kept open and never written to: a read of the other end waits
            return pipe[0];
        } catch (IOException e) {
            throw new FileNotFoundException("no pipe");
        }
    }
}
