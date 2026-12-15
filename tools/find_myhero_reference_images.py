"""Fetch public 2013-era MyHeroes screenshots as layout reference candidates.

The sources below are press articles and one public video storyboard that were
reached from web search. Each fetch is a plain GET of an already-published page
or image; nothing is executed, logged into, or paid for. The script stores the
small set of images that show a battle map or a lobby scene, plus the article
HTML that carries the original captions, so a later reviewer can re-check the
map identification without repeating the search.

Image pixels are not world coordinates. A screenshot can confirm that a class
building stands next to the princess room; it cannot produce a spawn position.
No client, server, configuration, database or archive is modified.
"""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import re
import sys
import time
import urllib.error
import urllib.request

ROOT = Path(__file__).resolve().parents[1]
USER_AGENT = ('Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 '
              '(KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36')

# 17173 试玩稿 (2013-04-02). The live page drops images in text extraction and
# answers 567 to non-browser clients; the 2013-11-14 Wayback capture keeps the
# original <img> markup and the caption after each <BR>.
PLAYTEST_ARCHIVE = ('http://web.archive.org/web/20131114202459id_/'
                    'http://newgame.17173.com/news/04022013/101246403_all.shtml')
PLAYTEST_ORIGINAL = 'http://newgame.17173.com/news/04022013/101246403_all.shtml'
PLAYTEST_KEEP = (9, 10, 11, 12, 13, 19, 24, 27)
PLAYTEST_IMAGE = 'http://images.17173.com/2013/xin/2013/04/01/cc0401fkys{:02d}.jpg'

# 17173 官方场景图稿 (2013-03-25), caption "迷雾森林".
SCENE_ARCHIVE = ('http://web.archive.org/web/20130327142150id_/'
                 'http://news.17173.com:80/content/2013-03-25/20130325092713752_1.shtml')
SCENE_ORIGINAL = 'https://news.17173.com/content/2013-03-25/20130325092713752_1.shtml'
SCENE_KEEP = ('mj0325aq03',)

# 新浪 2013-03-18 职业演示稿, one in-game battle frame and one tutorial frame.
SINA_ORIGINAL = 'https://games.sina.com.cn/o/n/2013-03-18/0942694948.shtml'
SINA_KEEP = {
    'U5732P115DT20130318093512': 'http://i2.sinaimg.cn/gm/2013/0318/U5732P115DT20130318093512.jpg',
    'U5732P115DT20130318093509': 'http://i0.sinaimg.cn/gm/2013/0318/U5732P115DT20130318093509.jpg',
}

# 游民星空 2014-07-26 不删档测试实录, lobby view for a later-build comparison.
GAMERSKY_ORIGINAL = 'https://ol.gamersky.com/201407/386774.shtml'
GAMERSKY_KEEP = {
    '20147261210CA8': 'http://img1.gamersky.com/image2014/07/20140726zch_06/gamersky_01small_02_20147261210CA8.jpg',
}

# Public video storyboard (progress-bar preview sprite) of a 2024 recording.
# Frames carry no world data; they are kept only to show the revival-server
# rendering of 悬空飞艇, never as an official layout.
BILI_BVID = 'BV1U61xYrED8'
BILI_SHOT = 'https://api.bilibili.com/x/player/videoshot?bvid={}&index=1'
BILI_FRAMES = (2, 20, 68)
BILI_DURATION_SEC = 456  # 7:36 from the public search metadata


def http_get(url: str, *, timeout: int = 60, attempts: int = 3) -> bytes:
    request = urllib.request.Request(url, headers={
        'User-Agent': USER_AGENT,
        'Accept-Language': 'zh-CN,zh;q=0.9',
    })
    last = None
    for attempt in range(attempts):
        try:
            return urllib.request.urlopen(request, timeout=timeout).read()
        except (urllib.error.URLError, TimeoutError, OSError) as error:
            last = error
            time.sleep(1 + attempt)
    raise RuntimeError(f'GET failed: {url}: {last}')


def decode_html(raw: bytes) -> str:
    for encoding in ('utf-8-sig', 'utf-8', 'gb18030'):
        try:
            return raw.decode(encoding)
        except UnicodeDecodeError:
            continue
    return raw.decode('gb18030', 'replace')


def caption_pairs(html: str, pattern: str) -> dict[int, str]:
    """Map an image number to the caption that follows its <BR> in the body."""
    pairs: dict[int, str] = {}
    for hit in re.finditer(pattern, html):
        number = int(hit.group(1))
        tail = html[hit.end():hit.end() + 400]
        caption = re.search(r'</A>\s*<BR>\s*([^<]{0,60})', tail, re.I)
        pairs[number] = re.sub(r'\s+', ' ', caption.group(1)).strip() if caption else ''
    return pairs


def store(folder: Path, name: str, raw: bytes) -> dict:
    folder.mkdir(parents=True, exist_ok=True)
    path = folder / name
    if not path.exists():
        path.write_bytes(raw)
    digest = hashlib.sha256(path.read_bytes()).hexdigest()
    return {'file': path.relative_to(ROOT).as_posix(), 'sha256': digest, 'bytes': path.stat().st_size}


def crop_frames(folder: Path, sprite: dict, grid: dict, sprite_url: str) -> list[dict]:
    """Cut the requested cells out of a Bilibili storyboard sprite.

    The sprite is a wall of 480x270 frames in reading order; the public API
    publishes the grid but not per-frame timestamps for this video, so the
    timestamp is interpolated from the duration and marked approximate.
    """
    try:
        from PIL import Image
    except ImportError:  # pragma: no cover - environment without Pillow
        return []
    columns = int(grid.get('img_x_len') or 0)
    width = int(grid.get('img_x_size') or 0)
    height = int(grid.get('img_y_size') or 0)
    if not columns or not width or not height:
        return []
    source = ROOT / sprite['file']
    image = Image.open(source)
    out = []
    for index in BILI_FRAMES:
        left = (index % columns) * width
        top = (index // columns) * height
        if left + width > image.width or top + height > image.height:
            continue
        path = folder / f'frame_{index:03d}.jpg'
        if not path.exists():
            image.crop((left, top, left + width, top + height)).convert('RGB').save(path, quality=92)
        out.append({
            'file': path.relative_to(ROOT).as_posix(),
            'sha256': hashlib.sha256(path.read_bytes()).hexdigest(),
            'source_url': sprite_url,
            'frame_index': index,
            'approx_time_sec': round(index * BILI_DURATION_SEC / 100, 1),
            'note': 'approximate timestamp interpolated from duration; API returned no index list',
        })
    return out


def run(output: Path) -> dict:
    sources: list[dict] = []
    skipped: list[dict] = []

    # 1) 17173 playtest article and its selected screenshots.
    html = decode_html(http_get(PLAYTEST_ARCHIVE, timeout=90))
    folder = output / 's1_17173_playtest_20130402'
    pairs = caption_pairs(html, r'cc0401fkys(\d+)\.jpg')
    artifacts = [store(folder, 'article.html', html.encode('utf-8'))]
    images = []
    for number in PLAYTEST_KEEP:
        url = PLAYTEST_IMAGE.format(number)
        try:
            raw = http_get(url)
        except RuntimeError as error:
            skipped.append({'source': 's1', 'number': number, 'reason': str(error)[:200]})
            continue
        record = store(folder, f'cc0401fkys{number:02d}.jpg', raw)
        record.update({'source_url': url, 'caption': pairs.get(number, '')})
        images.append(record)
    sources.append({
        'id': 's1_17173_playtest_20130402',
        'original_url': PLAYTEST_ORIGINAL,
        'archive_url': PLAYTEST_ARCHIVE,
        'html_caption_pairs': {str(k): v for k, v in sorted(pairs.items())},
        'images': images,
        'html': artifacts[0],
    })

    # 2) 17173 official scene gallery (caption "迷雾森林").
    html = decode_html(http_get(SCENE_ARCHIVE, timeout=90))
    folder = output / 's2_17173_scene_20130325'
    scene_caption = {}
    for name in SCENE_KEEP:
        number = name.replace('mj0325aq', '')
        hit = re.search(rf'{name}[^"]*"[^>]*>(?:</A>)?\s*<BR>\s*([^<]{{0,40}})', html, re.I)
        scene_caption[name] = re.sub(r'\s+', ' ', hit.group(1)).strip() if hit else ''
    images = []
    for name in SCENE_KEEP:
        url = f'http://images.17173.com/2013/news/2013/03/25/{name}.jpg'
        raw = http_get(url)
        record = store(folder, f'{name}.jpg', raw)
        record.update({'source_url': url, 'caption': scene_caption[name]})
        images.append(record)
    sources.append({
        'id': 's2_17173_scene_20130325',
        'original_url': SCENE_ORIGINAL,
        'archive_url': SCENE_ARCHIVE,
        'html_caption_pairs': scene_caption,
        'images': images,
        'html': store(folder, 'article.html', html.encode('utf-8')),
    })

    # 3) Sina class-demo article, two in-game frames.
    html = decode_html(http_get(SINA_ORIGINAL, timeout=90))
    folder = output / 's3_sina_class_demo_20130318'
    images = []
    for name, url in SINA_KEEP.items():
        record = store(folder, f'{name}.jpg', http_get(url))
        record.update({'source_url': url, 'caption': ''})
        images.append(record)
    sources.append({
        'id': 's3_sina_class_demo_20130318',
        'original_url': SINA_ORIGINAL,
        'archive_url': '',
        'images': images,
        'html': store(folder, 'article.html', html.encode('utf-8')),
    })

    # 4) Gamersky 2014 walkthrough, lobby frame.
    html = decode_html(http_get(GAMERSKY_ORIGINAL, timeout=90))
    folder = output / 's4_gamersky_20140726'
    images = []
    for name, url in GAMERSKY_KEEP.items():
        record = store(folder, f'gamersky_{name}.jpg', http_get(url))
        record.update({'source_url': url, 'caption': ''})
        images.append(record)
    sources.append({
        'id': 's4_gamersky_20140726',
        'original_url': GAMERSKY_ORIGINAL,
        'archive_url': '',
        'images': images,
        'html': store(folder, 'article.html', html.encode('utf-8')),
    })

    # 5) Bilibili storyboard frames of a 2024 revival-server recording.
    storyboard = json.loads(http_get(BILI_SHOT.format(BILI_BVID), timeout=60).decode('utf-8'))
    data = storyboard.get('data') or {}
    folder = output / 's5_bilibili_storyboard'
    frames = []
    if data.get('image'):
        sprite_url = data['image'][0]
        sprite_url = 'https:' + sprite_url if sprite_url.startswith('//') else sprite_url
        sprite = store(folder, 'sprite.jpg', http_get(sprite_url))
        frames.append({'file': sprite['file'], 'sha256': sprite['sha256'],
                       'source_url': sprite_url, 'frame_index': None})
        frames.extend(crop_frames(folder, sprite, data, sprite_url))
    sources.append({
        'id': 's5_bilibili_storyboard',
        'original_url': f'https://www.bilibili.com/video/{BILI_BVID}/',
        'archive_url': '',
        'storyboard_api': BILI_SHOT.format(BILI_BVID),
        'grid': {k: data.get(k) for k in ('img_x_len', 'img_y_len', 'img_x_size', 'img_y_size')},
        'sample_frames': list(BILI_FRAMES),
        'images': frames,
    })

    manifest = {
        'schema_version': 1,
        'purpose': 'public first-hand visual references for MyHeroes map/NPC review',
        'fetched_at_utc': time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime()),
        'sources': sources,
        'skipped': skipped,
        'limits': [
            'Screenshots show arrangement, not world coordinates.',
            'No login, payment, client execution or server change was involved.',
            'The 2024 Bilibili recording is a revival-server capture, not 2013官方录像.',
        ],
    }
    output.mkdir(parents=True, exist_ok=True)
    (output / 'manifest.json').write_text(
        json.dumps(manifest, ensure_ascii=False, indent=2) + '\n', encoding='utf-8')
    return manifest


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path,
                        default=ROOT / 'artifacts/myhero_original_visual_reference_candidates_20261201')
    args = parser.parse_args()
    manifest = run(args.output)
    summary = {source['id']: len(source['images']) for source in manifest['sources']}
    summary['skipped'] = len(manifest['skipped'])
    print(json.dumps(summary, ensure_ascii=True))
    return 0


if __name__ == '__main__':
    sys.exit(main())
