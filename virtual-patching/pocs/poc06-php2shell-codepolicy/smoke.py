# SPDX-License-Identifier: Apache-2.0
"""Run local benign uploads against a lab PHP-CGI binary. No HTTP listener."""
import argparse
import os
from pathlib import Path
import subprocess
import tempfile


def check(php, mode, progress):
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        script = root / "upload.php"
        script.write_text("""<?php
$f = $_FILES['doc'];
if ($f['error'] === UPLOAD_ERR_OK &&
    file_get_contents($f['tmp_name']) === 'hello' &&
    $_POST['title'] === 'test') echo 'upload-ok';
""")
        fields = [('title', 'test')]
        if progress:
            fields.append(('PHP_SESSION_UPLOAD_PROGRESS', 'sample'))
        body = ''.join(
            f'--vp06\r\nContent-Disposition: form-data; name="{name}"\r\n\r\n{value}\r\n'
            for name, value in fields
        )
        body += ('--vp06\r\nContent-Disposition: form-data; name="doc"; '
                 'filename="hello.txt"\r\nContent-Type: text/plain\r\n\r\nhello\r\n--vp06--\r\n')
        env = dict(os.environ, REQUEST_METHOD='POST', REDIRECT_STATUS='200',
                   SCRIPT_FILENAME=str(script), CONTENT_LENGTH=str(len(body)),
                   CONTENT_TYPE='multipart/form-data; boundary=vp06',
                   HTTP_COOKIE='PHPSESSID=vptest')
        result = subprocess.run(
            [php, '-n', '-d', f'session.save_path={root}', '-d', f'upload_tmp_dir={root}',
             '-d', 'session.upload_progress.enabled=1', '-d', 'session.upload_progress.cleanup=0'],
            env=env, input=body.encode(), capture_output=True, check=True, timeout=10)
        if not result.stdout.strip().endswith(b'upload-ok'):
            raise SystemExit(f'Upload failed: {result.stdout!r} {result.stderr!r}')
        session = root / 'sess_vptest'
        tracked = session.exists() and b'upload_progress_sample' in session.read_bytes()
        if tracked != (progress and mode == 'monitor'):
            raise SystemExit(f'Unexpected progress state for {mode}, progress field={progress}')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('php_cgi', type=Path)
    parser.add_argument('mode', choices=['monitor', 'enforce'])
    args = parser.parse_args()
    for enabled in (False, True):
        check(args.php_cgi.resolve(strict=True), args.mode, enabled)
    print(f'Ordinary upload and upload-progress checks passed in {args.mode} mode')
