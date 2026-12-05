"""Read PE32 import and export tables without loading the image."""

from struct import calcsize, unpack_from

def pe_tables(image):
    if image[:2] != b"MZ":
        raise ValueError("not a PE image")
    pe = unpack_from("<I", image, 0x3c)[0]
    if image[pe:pe + 4] != b"PE\0\0":
        raise ValueError("invalid PE signature")
    section_count = unpack_from("<H", image, pe + 6)[0]
    optional_size = unpack_from("<H", image, pe + 20)[0]
    optional = pe + 24
    if optional_size < 96 or unpack_from("<H", image, optional)[0] != 0x10b:
        raise ValueError("inventory requires PE32")
    base = unpack_from("<I", image, optional + 28)[0]
    header_size = unpack_from("<I", image, optional + 60)[0]
    directory_count = min(unpack_from("<I", image, optional + 92)[0],
                          (optional_size - 96) // 8)
    sections = []
    for i in range(section_count):
        section = optional + optional_size + i * 40
        rva, raw_size, raw_offset = unpack_from("<III", image, section + 12)
        sections.append((rva, raw_size, raw_offset))

    def region(rva):
        if 0 <= rva < header_size and rva < len(image):
            return rva, min(header_size, len(image))
        for start, size, offset in sections:
            if start <= rva < start + size:
                position = offset + rva - start
                end = min(offset + size, len(image))
                if position < end:
                    return position, end
        raise ValueError(f"unmapped PE RVA {rva:#x}")

    def read(rva, fmt):
        offset, end = region(rva)
        if offset + calcsize(fmt) > end:
            raise ValueError(f"truncated PE data at {rva:#x}")
        return unpack_from(fmt, image, offset)

    def string(rva):
        offset, end = region(rva)
        nul = image.find(b"\0", offset, end)
        if nul < 0:
            raise ValueError(f"unterminated PE string at {rva:#x}")
        return image[offset:nul].decode("ascii")

    def directory(index):
        if index >= directory_count:
            return 0, 0
        return unpack_from("<II", image, optional + 96 + index * 8)

    return base, directory, region, read, string

def pe_imports(image):
    base, directory, region, read, string = pe_tables(image)
    slots = {}
    for index, width, delay in ((1, 20, False), (13, 32, True)):
        rva, size = directory(index)
        if not rva:
            continue
        for offset in range(0, size - width + 1, width):
            fields = read(rva + offset, "<" + "I" * (width // 4))
            if not any(fields):
                break
            if delay:
                attributes, name, _, iat, lookup, *_ = fields
                to_rva = (lambda value: value) if attributes & 1 else (lambda value: value - base)
                name, iat, lookup = map(to_rva, (name, iat, lookup))
            else:
                lookup, _, _, name, iat = fields
                lookup = lookup or iat
                to_rva = lambda value: value
            if min(name, iat, lookup) <= 0:
                raise ValueError("incomplete import descriptor")
            dll = string(name).lower()
            table, end = region(lookup)
            for index in range((end - table) // 4):
                entry = unpack_from("<I", image, table + index * 4)[0]
                if not entry:
                    break
                ordinal = entry & 0xffff if entry & 0x80000000 else None
                symbol = None if ordinal is not None else string(to_rva(entry) + 2)
                slot = base + iat + index * 4
                slots[slot] = {"dll": dll, "name": symbol, "ordinal": ordinal, "delay": delay}
            else:
                raise ValueError(f"unterminated import lookup table for {dll}")
        else:
            raise ValueError("unterminated import descriptor table")
    return slots

def x86_code_ranges(image):
    """Return file-backed executable-section RVAs, only for x86 PE32."""
    pe_tables(image)
    pe = unpack_from("<I", image, 0x3c)[0]
    machine, count = unpack_from("<HH", image, pe + 4)
    if machine != 0x14c:
        return []
    table = pe + 24 + unpack_from("<H", image, pe + 20)[0]
    ranges = []
    for index in range(count):
        section = table + index * 40
        rva, size, offset = unpack_from("<III", image, section + 12)
        flags = unpack_from("<I", image, section + 36)[0]
        if flags & 0x20000000 and offset < len(image):
            ranges.append((rva, rva + min(size, len(image) - offset)))
    return ranges

def pe_exports(image):
    _, directory, region, read, string = pe_tables(image)
    rva, size = directory(0)
    if not rva:
        return {}
    if size < 40:
        raise ValueError("truncated export directory")
    _, _, _, _, _, ordinal_base, functions, names, eat, name_table, ordinal_table = read(
        rva, "<IIHHIIIIIII")
    exports = {}
    if functions:
        offset, end = region(eat)
        if functions > (end - offset) // 4:
            raise ValueError("truncated export address table")
    for index in range(functions):
        address = read(eat + index * 4, "<I")[0]
        if address:
            exports[ordinal_base + index] = {
                "rva": address, "names": [],
                "forwarder": string(address) if rva <= address < rva + size else None,
            }
    if names:
        offset, end = region(name_table)
        ordinal_offset, ordinal_end = region(ordinal_table)
        if names > min((end - offset) // 4, (ordinal_end - ordinal_offset) // 2):
            raise ValueError("truncated export name table")
    for index in range(names):
        name_rva = read(name_table + index * 4, "<I")[0]
        ordinal = ordinal_base + read(ordinal_table + index * 2, "<H")[0]
        if ordinal not in exports:
            raise ValueError("invalid named export ordinal")
        exports[ordinal]["names"].append(string(name_rva))
    return exports
