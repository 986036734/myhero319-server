"""Static MyGUI links and keyed image companions. No XML repairs or runtime claims."""
import re
import struct
import xml.etree.ElementTree as ET


def index_entries(data, by_key):
    """Validate an entire contiguous image index, including every outer key."""
    if len(data) < 4:
        raise ValueError("missing image index count")
    count, = struct.unpack_from("<I", data)
    cursor = 4 + count * 16
    if not count or cursor > len(data):
        raise ValueError("truncated image index")
    result = []
    seen = set()
    for hi, lo, offset, size in struct.iter_unpack("<4I", data[4:cursor]):
        key = hi, lo
        if key in seen or key not in by_key or offset != cursor or not size or size > len(data) - offset:
            raise ValueError("invalid image key or range")
        seen.add(key)
        cursor += size
        header = data[offset:min(cursor, offset + 18)]
        if header.startswith(b"DDS "):
            kind = "dds"
        elif header.startswith(b"\x89PNG\r\n\x1a\n"):
            kind = "png"
        elif header.startswith(b"\xff\xd8\xff"):
            kind = "jpeg"
        elif len(header) == 18 and header.startswith(b"\x00\x00\x02"):
            w, h, bits = struct.unpack_from("<HHB", header, 12)
            if not w or not h or bits not in (24, 32) or 18 + w*h*(bits//8) > size:
                raise ValueError("invalid nested TGA")
            kind = "tga"
        else:
            raise ValueError("unknown indexed image format")
        result.append((by_key[key][0].record_id, kind, offset, size))
    if cursor != len(data):
        raise ValueError("trailing image index bytes")
    return result


def tga_info(data):
    if len(data) < 18 or data[1] or data[2] not in (2, 10):
        raise ValueError("not a true-color TGA")
    w, h, depth = struct.unpack_from("<HHB", data, 12)
    if not w or not h or depth not in (24, 32):
        raise ValueError("invalid dimensions")
    pos = 18 + data[0]
    total = w*h
    if data[2] == 2:
        pos += total*(depth//8)
    else:
        while total > 0:
            if pos >= len(data):
                raise ValueError("truncated TGA packet")
            tag = data[pos]
            n = (tag & 127) + 1
            total -= n
            pos += 1 + (1 if tag & 128 else n)*(depth//8)
        if total != 0:
            raise ValueError("TGA run overflows image")
    if pos > len(data):
        raise ValueError("truncated pixel data")
    return dict(width=w, height=h, bits=depth, rle=data[2] == 10,
                tail_bytes=len(data)-pos, intact_footer=data[pos:].endswith(b"TRUEVISION-XFILE.\x00"))


def mygui_links(documents, types, resolver, rows):
    refs, animations = [], {}
    for rid, text in documents.items():
        if types[rid] != "xml" or '<MyGUI type="Resource"' not in text:
            continue
        # DonghuaResource has a preamble before <?xml and an incomplete final tag.
        # Parse only closed declarations, without synthesizing missing frames.
        for match in re.finditer(r'<Resource\b[^>]*>.*?</Resource>', text, re.S):
            fragment = match.group()
            if 'texture="' not in fragment and 'ResourceTrueTypeFont' not in fragment:
                continue
            resource = ET.fromstring(fragment)
            owner = resource.get("name")
            kind = resource.get("type")
            for obj in [resource, *resource.findall("Group")]:
                name = obj.get("texture")
                if not name:
                    continue
                target = resolver.by_key(name)
                refs.append((rid, owner, obj.get("name"), "texture", name, target))
                if owner == "Donghua" and kind == "ResourceImageSet":
                    for idx in obj.findall("Index"):
                        key = obj.get("name"), idx.get("name")
                        if key in animations:
                            raise ValueError("duplicate Donghua group and index")
                        animations[key] = dict(record_id=rid, texture_id=target,
                                               frames=len(idx.findall("Frame")))
            if kind == "ResourceTrueTypeFont":
                for prop in resource.findall("Property[@key='Source']"):
                    name = prop.get("value", "")
                    if name.lower().endswith(".ttf") and ";" not in name:
                        refs.append((rid, owner, None, "font", name, resolver.by_key(name)))

    mapped = []
    for row in rows:
        key = row["IconRes"], row["EmoticonRes"]
        mapped.append(dict(row, animation=animations.get(key)))
    return refs, mapped
