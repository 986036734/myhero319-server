#!/usr/bin/env python3
"""Fetch explicitly enumerated, source-linked candidate-client URLs as data only."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import datetime as dt
import hashlib
import json
from pathlib import Path
import time
import urllib.error
import urllib.request


class RedirectRecorder(urllib.request.HTTPRedirectHandler):
    def __init__(self):
        super().__init__()
        self.chain = []

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        self.chain.append({'status': code, 'from': req.full_url, 'to': newurl})
        if len(self.chain) > 8:
            raise ValueError('Redirect budget exceeded')
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def fetch(entry, out, limit, timeout):
    url = entry['url']
    redirect = RedirectRecorder()
    opener = urllib.request.build_opener(redirect)
    start = time.monotonic()
    result = dict(entry)
    result['checked_utc'] = dt.datetime.now(dt.timezone.utc).isoformat()
    result['method'] = entry.get('method', 'GET')
    result['redirects'] = redirect.chain
    result['body_file'] = None
    request = urllib.request.Request(url, method=result['method'],
                                     headers={'User-Agent': 'MyHero-artifact-audit/1.0'})
    try:
        try:
            response = opener.open(request, timeout=timeout)
        except urllib.error.HTTPError as error:
            response = error
        with response:
            result['status'] = response.status
            result['final_url'] = response.geturl()
            # Never retain response cookies, authorization, or ambient browser state.
            result['headers'] = {k: response.headers.get(k) for k in (
                'Content-Type', 'Content-Length', 'Content-Disposition', 'Last-Modified',
                'ETag', 'Location', 'Server') if response.headers.get(k) is not None}
            data = b''
            complete = result['method'] == 'HEAD'
            if result['method'] != 'HEAD':
                chunks = []
                size = 0
                while size <= limit and time.monotonic() - start < timeout * 2:
                    chunk = response.read(min(65536, limit + 1 - size))
                    if not chunk:
                        complete = True
                        break
                    chunks.append(chunk)
                    size += len(chunk)
                    if size > limit: break
                data = b''.join(chunks)
            result['body_complete'] = complete
            result['received_bytes'] = len(data)
            if data:
                token = hashlib.sha256(url.encode()).hexdigest()[:16]
                p = out / (token + '.body')
                p.write_bytes(data)
                result['body_file'] = str(p)
                result['body_sha256'] = hashlib.sha256(data).hexdigest()
                result['magic_hex'] = data[:24].hex()
                result['appears_pe'] = data[:2] == b'MZ'
    except Exception as error:
        result['error_type'] = type(error).__name__
        result['error'] = str(error)
    result['elapsed_seconds'] = round(time.monotonic() - start, 3)
    return result


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--urls', type=Path, required=True)
    ap.add_argument('--output-dir', type=Path, required=True)
    ap.add_argument('--max-body-bytes', type=int, default=4 * 1024 * 1024)
    ap.add_argument('--timeout', type=float, default=8)
    args = ap.parse_args()
    entries = json.loads(args.urls.read_text(encoding='utf-8-sig'))
    out = args.output_dir.resolve()
    out.mkdir(parents=True, exist_ok=True)
    with ThreadPoolExecutor(max_workers=5) as pool:
        results = list(pool.map(lambda entry: fetch(entry, out, args.max_body_bytes, args.timeout), entries))
    dest = out / 'fetch_results.json'
    dest.write_text(json.dumps({'kind': 'source_linked_http_observations', 'results': results,
        'executed_downloads': False, 'cookies_persisted': False,
        'note': 'Status and content observed now are not proof that historical resource servers were empty.'},
        ensure_ascii=False, indent=2) + '\n', encoding='utf-8')
    for r in results:
        print(json.dumps({k: r[k] for k in ('url', 'status', 'final_url', 'received_bytes',
            'body_complete', 'appears_pe', 'error_type', 'error') if k in r}, ensure_ascii=True))
    print('report:', dest)


if __name__ == '__main__':
    main()
