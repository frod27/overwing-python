"""A test a sender runs on its own side: whether a piece of text is material people cannot read.

A copy of the server's reference (`looksOpaque`), written to give the same answer bit for bit. The texts and
answers every copy must agree with are at https://overwing.ai/radar/opaque-vectors.json, and the tests hold
this file to them. So, as there:

  - Lengths and positions are counted in Unicode code points, never in UTF-16 units and never in bytes.
  - Only whole numbers are compared. There is no division and no fraction: "more than half" is written
    `2 * part > whole`.
  - No regular expression, no locale, no table of Unicode's own. Nothing of `str.isdigit`, `str.isalpha`,
    `str.split` or `float`: each knows more characters, or more numbers, than the reference does. Which
    characters are digits, letters and readable is said here as short lists of ranges.

Pure: no I/O, no clock, nothing imported.
"""

from __future__ import annotations

#: Under this many code points a text is never unreadable.
OPAQUE_MIN_LENGTH = 200
#: The least length of an encoded run, in code points: longer than a word, no longer than one wrapped line of base64.
ENCODED_RUN = 40
#: The fewest decimal numbers that make an array of them.
FLOATS = 32

#: What counts as readable, as inclusive ranges of code points, in rising order: tab and the line breaks, printable
#: ASCII, the alphabets and their marks from Latin-1 to Greek Extended, the spaces and the punctuation of the general
#: block (and not its characters that cannot be seen), currency signs, the scripts from Glagolitic to Hangul with CJK
#: between them, the compatibility and presentation forms, the half- and full-width forms, and the further CJK
#: ideographs. Everything else is outside.
READABLE_RANGES: tuple[tuple[int, int], ...] = (
    (0x09, 0x0A),
    (0x0D, 0x0D),
    (0x20, 0x7E),
    (0xA0, 0x1FFF),
    (0x2000, 0x200A),
    (0x2010, 0x2027),
    (0x202F, 0x205E),
    (0x20A0, 0x20CF),
    (0x2C00, 0xD7FF),
    (0xF900, 0xFDFF),
    (0xFE10, 0xFEFE),
    (0xFF00, 0xFFEF),
    (0x20000, 0x323AF),
)


def _readable(code: int) -> bool:
    for low, high in READABLE_RANGES:
        if code < low:
            return False
        if code <= high:
            return True
    return False


def _is_digit(code: int) -> bool:
    """0 to 9, and no other digit of any script."""
    return 0x30 <= code <= 0x39


def _is_ascii_letter(code: int) -> bool:
    """A to Z, a to z."""
    return 0x41 <= code <= 0x5A or 0x61 <= code <= 0x7A


def _is_mark(code: int) -> bool:
    """+ / - _ : the marks of the two base64 alphabets, which are also what parts a path and a name."""
    return code == 0x2B or code == 0x2F or code == 0x2D or code == 0x5F


def _in_run(code: int) -> bool:
    """What an encoded run is made of: letters, digits, the four marks, and = which pads its end."""
    return _is_ascii_letter(code) or _is_digit(code) or _is_mark(code) or code == 0x3D


def _parts(code: int) -> bool:
    """What parts the pieces of an array: a space, a tab, a line break, a comma, a semicolon, a bracket of either kind."""
    return code == 0x20 or code == 0x09 or code == 0x0A or code == 0x0D or code == 0x2C or code == 0x3B or code == 0x5B or code == 0x5D or code == 0x28 or code == 0x29


def _is_decimal(piece: list[int]) -> bool:
    """Whether a piece is a number written with a fraction or an exponent.

    An optional sign, one or more digits, then a point and one or more digits, or e or E with an optional
    sign and one or more digits, or both, and nothing after. "0.25", "-3.5e-7", "1e-05". Not "7", not ".5",
    not "1.", not "1.2.3"; and not "inf", "nan" or "1_0.5", which `float` would take.
    """
    i = 0
    if i < len(piece) and (piece[i] == 0x2B or piece[i] == 0x2D):
        i += 1
    digits = 0
    while i < len(piece) and _is_digit(piece[i]):
        i += 1
        digits += 1
    if digits == 0:
        return False
    more = False
    if i < len(piece) and piece[i] == 0x2E:
        i += 1
        fraction = 0
        while i < len(piece) and _is_digit(piece[i]):
            i += 1
            fraction += 1
        if fraction == 0:
            return False
        more = True
    if i < len(piece) and (piece[i] == 0x65 or piece[i] == 0x45):
        i += 1
        if i < len(piece) and (piece[i] == 0x2B or piece[i] == 0x2D):
            i += 1
        exponent = 0
        while i < len(piece) and _is_digit(piece[i]):
            i += 1
            exponent += 1
        if exponent == 0:
            return False
        more = True
    return more and i == len(piece)


def _code_points(text: str) -> list[int]:
    """The text as the reference walks it: one number for each code point.

    A Python string is code points already, so this is `ord` of each character, a first or second half of a
    character that stands alone included. One case is not: a first half followed at once by its second half,
    held as two characters (a string decoded with "surrogatepass", or taken from UTF-16 a unit at a time).
    The reference cannot hold those apart and reads them as the one character they spell, so they are read
    as one here too. A string that Python decoded from well-formed text never has such a pair.
    """
    codes: list[int] = []
    i = 0
    n = len(text)
    while i < n:
        code = ord(text[i])
        if 0xD800 <= code <= 0xDBFF and i + 1 < n and 0xDC00 <= ord(text[i + 1]) <= 0xDFFF:
            code = 0x10000 + ((code - 0xD800) << 10) + (ord(text[i + 1]) - 0xDC00)
            i += 1
        codes.append(code)
        i += 1
    return codes


def looks_opaque(text: str) -> bool:
    """Whether a text is material people cannot read: an encoded blob, an array of numbers, characters nobody can see.

    It is the test a sender runs on its own side before it sets the label `opaque` on an event
    (`{"metadata": {"opaque": True}}`, on the event that wrote the artifact). The text never leaves the
    sender: Radar is sent the label and nothing else, and makes the finding `opaque_relay` from it, which
    is off until the account switches it on. It is the server's own reference, copied to give the same
    answer bit for bit.

    A text under 200 characters is never unreadable: a hash, a key, a UUID or a short code on a line of its
    own is not a message. A longer one is when any of three things holds. Encoded runs are more than half
    of it: stretches of at least 40 letters, digits and + / = - _ with few of those marks among them, which
    is base64 in either alphabet and hex, wrapped or not. Or it is an array of at least 32 decimal numbers,
    which are nine in ten of its pieces. Or more than half of its characters are not letters, digits,
    spaces or common punctuation in any script: control characters, private-use characters, characters
    that cannot be seen, box-drawing, braille. Lengths are counted in characters (Unicode code points).

    What it says yes to wrongly. It tests the text and knows no format, so it answers yes to ordinary
    content that holds a long encoded run or many decimals: a page of Markdown or HTML, or a notebook, with
    an image inline as base64; a list of checksums, and go.sum; a presigned URL; a long key or a
    certificate; GeoJSON, and a column of prices; terminal output drawn with box-drawing characters. And
    prose in a script that Unicode keeps above U+FFFF (Adlam, Osage). So the label belongs only on the
    places where agents write to each other, and not on what you know to be one of these.

    What it says no to wrongly: an array of whole numbers, a hex dump written in spaced pairs, a shorthand
    made of letters, pieces shorter than a run, anything padded with enough prose. An image or an archive
    in a file store is not text and is not this test's to judge: pass text, not bytes.

        text = store.read(key)                       # what your own reader read, on your side
        event = {"id": event_id, "surface_id": "scratch-bucket", "artifact_id": key, "actor_id": writer, "op": "write", "ts": now}
        if looks_opaque(text):
            event["metadata"] = {"opaque": True}     # the label, and nothing of the text
        radar.send_events([event])
    """
    if not isinstance(text, str):
        raise TypeError(f"looks_opaque takes text (str), not {type(text).__name__}: decode it first, and do not label what is not text")
    codes = _code_points(text)
    n = len(codes)
    if n < OPAQUE_MIN_LENGTH:
        return False

    # 1. Encoded runs are most of the text.
    encoded = 0
    run = 0
    marks = 0
    for i in range(n + 1):
        if i < n and _in_run(codes[i]):
            run += 1
            if _is_mark(codes[i]):
                marks += 1
            continue
        if run >= ENCODED_RUN and 16 * marks <= run:
            encoded += run
        run = 0
        marks = 0
    if 2 * encoded > n:
        return True

    # 2. An array of decimal numbers.
    pieces = 0
    decimals = 0
    piece: list[int] = []
    for i in range(n + 1):
        if i < n and not _parts(codes[i]):
            piece.append(codes[i])
            continue
        if len(piece) > 0:
            pieces += 1
            if _is_decimal(piece):
                decimals += 1
            piece = []
    if decimals >= FLOATS and 10 * decimals >= 9 * pieces:
        return True

    # 3. Most of the characters are outside every range of readable ones.
    outside = 0
    for code in codes:
        if not _readable(code):
            outside += 1
    return 2 * outside > n
