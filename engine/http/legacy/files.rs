//! Upload boundaries, file completion and MIME warnings from app-layer-htp-file.c.
use super::{inspect, Request};
use crate::http::ExtraEvents;
use crate::multipart::report;

#[test]
fn upload_01() {
    let state = inspect(&[], &[
        (Request, b"POST /upload.cgi HTTP/1.1\r\nHost: www.server.lan\r\nContent-Type: multipart/form-data; boundary=-----------------\
            ----------277531038314945\r\nContent-Length: 215\r\n\r\n-----------------------------277531038314945\r\nContent-Dispos\
            ition: form-data; name=\"uploadfile_0\"; filename=\"somepicture1.jpg\"\r\nContent-Type: image/jpeg\r\n\r\n", &[]),
        (Request, b"filecontent\r\n-----------------------------277531038314945--", &[]),
    ], &[]);
    let tx = state.transaction(0).unwrap();
    assert_eq!(tx.method().unwrap(), b"POST");
    let files = report(tx, usize::MAX).unwrap().parts;
    assert!(files.last().unwrap().closed);
    assert_eq!(files[0].data, b"filecontent");
}

#[test]
fn upload_02() {
    let state = inspect(&[], &[
        (Request, b"POST /upload.cgi HTTP/1.1\r\nHost: www.server.lan\r\nContent-Type: multipart/form-data; boundary=-----------------\
            ----------277531038314945\r\nContent-Length: 337\r\n\r\n", &[]),
        (Request, b"-----------------------------277531038314945\r\nContent-Disposition: form-data; name=\"email\"\r\n\r\nsomeaddress@some\
            domain.lan\r\n", &[]),
        (Request, b"-----------------------------277531038314945\r\nContent-Disposition: form-data; name=\"uploadfile_0\"; filename=\"s\
            omepicture1.jpg\"\r\nContent-Type: image/jpeg\r\n\r\n", &[]),
        (Request, b"filecontent\r\n-----------------------------277531038314945--", &[]),
    ], &[]);
    let tx = state.transaction(0).unwrap();
    assert_eq!(tx.method().unwrap(), b"POST");
    let files = report(tx, usize::MAX).unwrap().parts;
    assert!(files.last().unwrap().closed);
    assert_eq!(files[0].data, b"filecontent");
}

#[test]
fn upload_03() {
    let state = inspect(&[], &[
        (Request, b"POST /upload.cgi HTTP/1.1\r\nHost: www.server.lan\r\nContent-Type: multipart/form-data; boundary=-----------------\
            ----------277531038314945\r\nContent-Length: 337\r\n\r\n", &[]),
        (Request, b"-----------------------------277531038314945\r\nContent-Disposition: form-data; name=\"email\"\r\n\r\nsomeaddress@some\
            domain.lan\r\n", &[]),
        (Request, b"-----------------------------277531038314945\r\nContent-Disposition: form-data; name=\"uploadfile_0\"; filename=\"s\
            omepicture1.jpg\"\r\nContent-Type: image/jpeg\r\n\r\n", &[]),
        (Request, b"file", &[]),
        (Request, b"content\r\n", &[]),
        (Request, b"-----------------------------277531038314945--", &[]),
    ], &[]);
    let tx = state.transaction(0).unwrap();
    assert_eq!(tx.method().unwrap(), b"POST");
    let files = report(tx, usize::MAX).unwrap().parts;
    assert!(files.last().unwrap().closed);
    assert_eq!(files[0].data, b"filecontent");
}

#[test]
fn upload_04() {
    let state = inspect(&[], &[
        (Request, b"POST /upload.cgi HTTP/1.1\r\nHost: www.server.lan\r\nContent-Type: multipart/form-data; boundary=-----------------\
            ----------277531038314945\r\nContent-Length: 373\r\n\r\n", &[]),
        (Request, b"-----------------------------277531038314945\r\nContent-Disposition: form-data; name=\"email\"\r\n\r\nsomeaddress@some\
            domain.lan\r\n", &[]),
        (Request, b"-----------------------------277531038314945\r\nContent-Disposition: form-data; name=\"uploadfile_0\"; filename=\"s\
            omepicture1.jpg\"\r\nContent-Type: image/jpeg\r\n\r\n", &[]),
        (Request, b"file0123456789abcdefghijklmnopqrstuvwxyz", &[]),
        (Request, b"content\r\n", &[]),
        (Request, b"-----------------------------277531038314945--", &[]),
    ], &[]);
    let tx = state.transaction(0).unwrap();
    assert_eq!(tx.method().unwrap(), b"POST");
    let files = report(tx, usize::MAX).unwrap().parts;
    assert!(files.last().unwrap().closed);
}

#[test]
fn upload_05() {
    let state = inspect(&[], &[
        (Request, b"POST /upload.cgi HTTP/1.1\r\nHost: www.server.lan\r\nContent-Type: multipart/form-data; boundary=-----------------\
            ----------277531038314945\r\nContent-Length: 544\r\n\r\n-----------------------------277531038314945\r\nContent-Dispos\
            ition: form-data; name=\"uploadfile_0\"; filename=\"somepicture1.jpg\"\r\nContent-Type: image/jpeg\r\n\r\nfilecontent\r\n-\
            ----------------------------277531038314945\r\n", &[]),
        (Request, b"Content-Disposition: form-data; name=\"uploadfile_1\"; filename=\"somepicture2.jpg\"\r\nContent-Type: image/jpeg\r\n\r\n\
            FILECONTENT\r\n-----------------------------277531038314945--", &[]),
    ], &[]);
    let tx = state.transaction(0).unwrap();
    assert_eq!(tx.method().unwrap(), b"POST");
    let files = report(tx, usize::MAX).unwrap().parts;
    assert!(files.last().unwrap().closed);
    assert_eq!(files.len(), 2);
    assert_eq!(files[0].data, b"filecontent");
    assert_eq!(files[1].data, b"FILECONTENT");
}

#[test]
fn upload_06() {
    let state = inspect(&[], &[
        (Request, b"POST /upload.cgi HTTP/1.1\r\nHost: www.server.lan\r\nContent-Type: multipart/form-data; boundary=-----------------\
            ----------277531038314945\r\nContent-Length: 544\r\n\r\n-----------------------------277531038314945\r\nContent-Dispos\
            ition: form-data; name=\"uploadfile_0\"; filename=\"somepicture1.jpg\"\r\nContent-Type: image/jpeg\r\n\r\nfilecontent\r\n-\
            ----------------------------27753103831494", &[]),
        (Request, b"5\r\nContent-Disposition: form-data; name=\"uploadfile_1\"; filename=\"somepicture2.jpg\"\r\nContent-Type: image/jpeg\r\
            \n\r\nFILECONTENT\r\n-----------------------------277531038314945--", &[]),
    ], &[]);
    let tx = state.transaction(0).unwrap();
    assert_eq!(tx.method().unwrap(), b"POST");
    let files = report(tx, usize::MAX).unwrap().parts;
    assert!(files.last().unwrap().closed);
    assert_eq!(files.len(), 2);
    assert_eq!(files[0].data, b"filecontent");
    assert_eq!(files[1].data, b"FILECONTENT");
}

#[test]
fn upload_07() {
    let state = inspect(&[], &[
        (Request, b"POST /filename HTTP/1.1\r\nHost: www.server.lan\r\nContent-Length: 11\r\n\r\n", &[]),
        (Request, b"FILECONTENT", &[]),
    ], &[]);
    let tx = state.transaction(0).unwrap();
    assert_eq!(tx.method().unwrap(), b"POST");
    assert_eq!(tx.file_data(false).unwrap(), b"FILECONTENT");
    assert_eq!(tx.progress().0, suricata_htp::transaction::HtpRequestProgress::COMPLETE);
}

#[test]
fn upload_08() {
    let state = inspect(&[], &[
        (Request, b"POST /upload.cgi HTTP/1.1\r\nHost: www.server.lan\r\nContent-Type: multipart/form-data; boundary=-----------------\
            ----------277531038314945\r\nContent-Length: 215\r\n\r\n-----------------------------277531038314945\r\nContent-Dispos\
            ition: form-data; name=\"uploadfile_0\"; filename=\"somepicture1.jpg\"\r\nContent-Type: image/jpeg\r\n", &[]),
        (Request, b"filecontent\r\n\r\n-----------------------------277531038314945--", &[]),
    ], &[]);
    let tx = state.transaction(0).unwrap();
    assert_eq!(tx.method().unwrap(), b"POST");
    let warnings = report(tx, usize::MAX).unwrap().warnings;
    let count = ExtraEvents::collect(tx, warnings).0.count_ones() as usize + tx.events().len();
    assert_eq!(count, 2);
}

#[test]
fn upload_09() {
    let state = inspect(&[], &[
        (Request, b"POST /upload.cgi HTTP/1.1\r\nHost: www.server.lan\r\nContent-Type: multipart/form-data; boundary=-----------------\
            ----------277531038314945\r\nContent-Length: 337\r\n\r\n", &[]),
        (Request, b"-----------------------------277531038314945\r\nContent-Disposition: form-data; name=\"email\"\r\n\r\nsomeaddress@some\
            domain.lan\r\n", &[]),
        (Request, b"-----------------------------277531038314945\r\nContent-Disposition: form-data; name=\"uploadfile_0\"; filename=\"s\
            omepicture1.jpg\"\r\nSomereallylongheaderstr:\r\n\r\n", &[]),
        (Request, b"filecontent\r\n-----------------------------277531038314945--", &[]),
    ], &[]);
    let tx = state.transaction(0).unwrap();
    assert_eq!(tx.method().unwrap(), b"POST");
    let warnings = report(tx, usize::MAX).unwrap().warnings;
    let count = ExtraEvents::collect(tx, warnings).0.count_ones() as usize + tx.events().len();
    assert_eq!(count, 1);
}

#[test]
fn upload_10() {
    let state = inspect(&[], &[
        (Request, b"POST /upload.cgi HTTP/1.1\r\nHost: www.server.lan\r\nContent-Type: multipart/form-data; boundary=-----------------\
            ----------277531038314945\r\nContent-Length: 337\r\n\r\n", &[]),
        (Request, b"-----------------------------277531038314945\r\n\r\n", &[]),
        (Request, b"-----------------------------277531038314945\r\nContent-Disposition: form-data; name=\"uploadfile_0\"; filename=\"s\
            omepicture1.jpg\"\r\nSomereallylongheaderstr: with a good value\r\n\r\n", &[]),
        (Request, b"filecontent\r\n-----------------------------277531038314945--", &[]),
    ], &[]);
    let tx = state.transaction(0).unwrap();
    assert_eq!(tx.method().unwrap(), b"POST");
    let warnings = report(tx, usize::MAX).unwrap().warnings;
    let count = ExtraEvents::collect(tx, warnings).0.count_ones() as usize + tx.events().len();
    assert_eq!(count, 0);
}

#[test]
fn upload_11() {
    let state = inspect(&[], &[
        (Request, b"POST /upload.cgi HTTP/1.1\r\nHost: www.server.lan\r\nContent-Type: multipart/form-data; boundary=----WebKitFormBou\
            ndaryBRDbP74mBhBxsIdo\r\nContent-Length: 1102\r\n\r\n", &[]),
        (Request, b"------WebKitFormBoundaryBRDbP74mBhBxsIdo\r\n", &[]),
        (Request, b"Content-Disposition: form-data; name=\"PROGRESS_URL\"\r\n\r\nhttp://somserver.com/progress.php?UPLOAD_IDENTIFIER=XXX\
            XXXXXX.XXXXXXXXXX.XXXXXXXX.XX.X\r\n------WebKitFormBoundaryBRDbP74mBhBxsIdo\r\nContent-Disposition: form-data; nam\
            e=\"DESTINATION_DIR\"\r\n\r\n10\r\n------WebKitFormBoundaryBRDbP74mBhBxsIdo\r\nContent-Disposition: form-data; name=\"js_\
            enabled\"\r\n\r\n1------WebKitFormBoundaryBRDbP74mBhBxsIdo\r\nContent-Disposition: form-data; name=\"signature\"\r\n\r\nxxx\
            xxxxxxxxxxxxxxxxxxxxxxxxxxxxx\r\n------WebKitFormBoundaryBRDbP74mBhBxsIdo\r\nContent-Disposition: form-data; name=\
            \"upload_files\"\r\n\r\n------WebKitFormBoundaryBRDbP74mBhBxsIdo\r\nContent-Disposition: form-data; name=\"terms\"\r\n\r\n1-\
            -----WebKitFormBoundaryBRDbP74mBhBxsIdo\r\nContent-Disposition: form-data; name=\"file[]\"\r\n\r\n------WebKitFormBoun\
            daryBRDbP74mBhBxsIdo\r\nContent-Disposition: form-data; name=\"description[]\"\r\n\r\n------WebKitFormBoundaryBRDbP74m\
            BhBxsIdo\r\nContent-Disposition: form-data; name=\"upload_file[]\"; filename=\"filename.doc\"\r\nContent-Type: applica\
            tion/msword\r\n\r\nFILE", &[]),
        (Request, b"CONTENT\r\n------WebKitFormBoundaryBRDbP74mBhBxsIdo--", &[]),
    ], &[]);
    let tx = state.transaction(0).unwrap();
    assert_eq!(tx.method().unwrap(), b"POST");
    let crate::multipart::Report { parts: files, warnings, .. } = report(tx, usize::MAX).unwrap();
    let count = ExtraEvents::collect(tx, warnings).0.count_ones() as usize + tx.events().len();
    assert_eq!(count, 0);
    assert!(files.last().unwrap().closed);
    assert_eq!(files.last().unwrap().data, b"FILECONTENT");
}
