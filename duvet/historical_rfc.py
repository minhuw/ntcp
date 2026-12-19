"""Lossless text preparation for legacy RFC book and indented-heading layouts.

Only recognized publication furniture at page edges and heading indentation are
changed. Body text, including figures, spelling and punctuation, is retained.
The raw official download remains the provenance authority.

An early memo (RFC 826: a "Request For Comments:" identity line, no Category,
no section numbers or page furniture) has only centered named headings; their
indentation is removed so that Duvet recognizes them. Its other headings are
unnumbered text ("Packet Reception:") that Duvet cannot section, so the body
remains in the named section that precedes it.
"""
import re


IDENTITY = re.compile(r"^(?:Request [Ff]or Comments:|RFC:)\s*([1-9][0-9]*)\b|^RFC ([1-9][0-9]*) {2,}", re.M)
DATE = re.compile(r"(?:(?:[1-3]?[0-9] )?(?:Jan(?:uary)?|Feb(?:ruary)?|Mar(?:ch)?|Apr(?:il)?|May|June?|July?|Aug(?:ust)?|Sep(?:tember)?|Oct(?:ober)?|Nov(?:ember)?|Dec(?:ember)?) [12][0-9]{3})")


def identity(raw, number):
    text = raw.decode("utf-8-sig")
    matches = [a or b for a, b in IDENTITY.findall(text[:4000])]
    if not matches:
        return False
    # The colon-form identity can be repeated inside a book; compact running
    # headers identify indented legacy publications. Conflicting identities
    # cannot be explained away as removable page furniture.
    matches += re.findall(r"^RFC:\s*([1-9][0-9]*)\b", text, re.M)
    matches += re.findall(r"^RFC([1-9][0-9]*) {2,}", text, re.M)
    return bool(matches) and set(matches) == {str(number)}


# The named headings Duvet's IETF parser recognizes that occur in early memos.
NAMED_HEADINGS = ("Abstract",)
PRESERVED_UNNUMBERED = ("References", "REFERENCES")


def needs_legacy_metadata(raw, number=None):
    text = raw.decode("utf-8-sig")
    return (number != 1191
            and not re.search(r"^Category:", text, re.M)
            and bool(IDENTITY.search(text[:4000])))


def early_memo(raw):
    text = raw.decode("utf-8-sig")
    return bool(re.search(r"^Request For Comments:\s*[1-9][0-9]*\b", text[:4000], re.M)
                and not re.search(r"^Category:", text, re.M))


def unnumbered_legacy(raw):
    text = raw.decode("utf-8-sig")
    if (re.search(r"^Category:", text, re.M)
            or early_memo(raw)
            or re.search(r"^(?:1\.|Status of [Tt]his Memo)\b", text, re.M)
            or re.search(r"^RFC:\s*[1-9][0-9]*\b", text[:4000], re.M)
            or re.search(r"^RFC[1-9][0-9]* {2,}", text, re.M)):
        return False
    return bool(IDENTITY.search(text[:4000]))


def legacy_layout(raw):
    text = raw.decode("utf-8-sig")
    return bool(re.search(r"^RFC:\s*[1-9][0-9]*\b", text[:4000], re.M)
                or re.search(r"^RFC[1-9][0-9]* {2,}", text, re.M)
                or early_memo(raw)
                or unnumbered_legacy(raw))


def indented_gap_headings(lines):
    """Find indented top-level numbered headings (e.g. RFC 1071's `     2.  Calculating the Checksum`)
    bridging a gap between unindented `n-1.` and `n+1.` headings."""
    unindented = []
    for idx, line in enumerate(lines):
        if idx > 0 and not lines[idx - 1].strip() and "..." not in line:
            match = re.match(r"^([1-9][0-9]*)\.\s+[A-Z]", line)
            if match:
                unindented.append((idx, int(match[1])))
    if len(unindented) < 2:
        return set()
    indices = set()
    for (prev_idx, prev_num), (next_idx, next_num) in zip(unindented, unindented[1:]):
        if next_num <= prev_num + 1:
            continue
        expected = prev_num + 1
        for idx in range(prev_idx + 1, next_idx):
            line = lines[idx]
            if not line.startswith(" ") or "..." in line or lines[idx - 1].strip():
                continue
            if idx + 1 < len(lines) and lines[idx + 1].strip():
                continue
            match = re.match(r"^ +([1-9][0-9]*)\.\s+[A-Z]", line)
            if match and int(match[1]) == expected:
                indices.add(idx)
                expected += 1
    return indices


def prepare(raw):
    if not legacy_layout(raw):
        text = raw.decode("utf-8-sig")
        raw_lines = text.splitlines(keepends=True)
        gap = indented_gap_headings([line.rstrip("\r\n") for line in raw_lines])
        if not gap:
            return raw
        for idx in gap:
            raw_lines[idx] = raw_lines[idx].lstrip(" ")
        return "".join(raw_lines).encode()
    text = raw.decode("utf-8-sig")
    early = early_memo(raw)
    unnumbered = unnumbered_legacy(raw)
    book = bool(re.search(r"^RFC:\s*[1-9][0-9]*\b", text[:4000], re.M))
    # Book running headers repeat the publication title/date and the enclosing
    # top-level section title. Derive those strings from actual title/headings;
    # never classify arbitrary body lines as furniture by their indentation.
    headings = set(re.findall(r"^\s*[1-9][0-9]*\.\s+([A-Z][A-Z &-]+)\s*$", text, re.M))
    titles = set(re.findall(r"^ {8,}([A-Z][A-Z ]*[A-Z]) *$", text[:4000], re.M))
    dates = set(DATE.findall(text[:4000]))
    furniture = {s.casefold() for s in headings | titles | dates}
    rfc_nums = [a or b for a, b in IDENTITY.findall(text[:4000])]
    rfc_tag = f"RFC {rfc_nums[0]}" if rfc_nums else ""
    underlined_style = unnumbered and bool(re.search(r"^-{5,}$", text, re.M))
    unnumbered_headings = set()
    if unnumbered:
        all_lines = text.splitlines()
        for idx, l in enumerate(all_lines):
            if not (re.fullmatch(r"[A-Z][A-Za-z ]+[A-Za-z]", l) and idx > 0 and not all_lines[idx - 1].strip()):
                continue
            if underlined_style:
                if idx + 1 < len(all_lines) and re.fullmatch(r"-{5,}", all_lines[idx + 1]):
                    unnumbered_headings.add(l)
            elif idx + 1 < len(all_lines) and not all_lines[idx + 1].strip():
                unnumbered_headings.add(l)
    output = []
    sec_num = 0
    for page_index, page in enumerate(text.split("\f")):
        lines = page.splitlines()
        nonempty = [i for i, line in enumerate(lines) if line.strip()]
        edge = set(nonempty[:3]) if page_index else set()
        bottom_edge = set(nonempty[-1:]) if nonempty else set()
        book_header = (book and any(lines[i].strip() in dates for i in edge)
                       and any(lines[i].strip().upper() in titles for i in edge))
        rfc_header_lines = [i for i in edge if rfc_tag and rfc_tag in lines[i]] if (unnumbered and page_index > 0) else []
        unnumbered_header = bool(rfc_header_lines)
        rfc_next_line = rfc_header_lines[0] + 1 if rfc_header_lines else -1
        for i, line in enumerate(lines):
            stripped = line.strip()
            # Numeric and Roman book page numbers, including trailing spaces.
            if re.fullmatch(r"\[Page (?:[1-9][0-9]*|[ivxlcdm]+)\]", stripped):
                continue
            if unnumbered and i in bottom_edge and re.search(r"\[[Pp]age [1-9][0-9]*\]", stripped):
                continue
            if re.fullmatch(r"RFC[1-9][0-9]* {2,}.*", line) and i in edge:
                continue
            if book_header and i in edge and stripped.casefold() in furniture:
                continue
            if unnumbered_header and i in edge and (
                    (rfc_tag and rfc_tag in stripped)
                    or bool(DATE.fullmatch(stripped))
                    or (i == rfc_next_line and stripped in unnumbered_headings)):
                continue
            # A hierarchical heading (with a textual title) or a centered,
            # uppercase top-level heading. Dotted TOC entries stay untouched.
            if i > 0 and not lines[i - 1].strip() and "..." not in line and (re.fullmatch(r"\s*[1-9][0-9]*(?:\.[0-9]+)+\.?\s+[A-Z].*", line)
                                      or re.fullmatch(r"\s*[1-9][0-9]*\.\s+[A-Z][A-Z &-]+\s*", line)):
                line = line.lstrip()
            # A centered named heading of an early memo, set off by blank lines.
            if (early and stripped in NAMED_HEADINGS and i > 0 and not lines[i - 1].strip()
                    and (i + 1 == len(lines) or not lines[i + 1].strip())):
                line = stripped
            # Number unnumbered top-level headings in early RFCs (e.g. RFC 768,
            # RFC 792) so Duvet's IETF parser can index every original section
            # without altering body prose.
            is_unnumbered_heading = (
                unnumbered and line in unnumbered_headings
                and (underlined_style or line not in PRESERVED_UNNUMBERED)
                and i > 0 and not lines[i - 1].strip()
                and ((i + 1 < len(lines) and re.fullmatch(r"-{5,}", lines[i + 1])) if underlined_style
                     else (i + 1 < len(lines) and not lines[i + 1].strip())))
            if is_unnumbered_heading:
                sec_num += 1
                line = f"{sec_num}. {line}"
            output.append(line)
        output.append("")
    return ("\n".join(output).rstrip("\n") + "\n").encode()
