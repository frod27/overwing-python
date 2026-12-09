import hashlib
import json
from pathlib import Path

import pytest

import overwing
from overwing import _opaque, looks_opaque

# The server's own list of texts and answers (src/lib/swarm/opaque-vectors.json, served at
# https://overwing.ai/radar/opaque-vectors.json), copied byte for byte. Every copy of the test must agree with every line.
VECTORS_FILE = Path(__file__).parent / "opaque-vectors.json"
VECTORS_SHA256 = "9fcf0ae1dc182a30927c43c7d651692b2b6420e32de1e910a6f6be5bf7a96ad3"
# Read as JSON from the bytes: an escape for half a character (\\ud800) stays half a character, where a text that had
# been through UTF-8 could not hold one.
SAID = json.loads(VECTORS_FILE.read_bytes())
VECTORS = SAID["vectors"]


def test_the_vectors_are_the_servers_file_unchanged():
    assert hashlib.sha256(VECTORS_FILE.read_bytes()).hexdigest() == VECTORS_SHA256
    assert len(VECTORS) == 91 and len({v["name"] for v in VECTORS}) == 91
    assert sum(v["opaque"] for v in VECTORS) == 33


def test_the_numbers_and_the_ranges_are_the_ones_the_file_gives():
    assert SAID["constants"] == {"min_length": _opaque.OPAQUE_MIN_LENGTH, "encoded_run": _opaque.ENCODED_RUN, "floats": _opaque.FLOATS}
    assert [list(r) for r in _opaque.READABLE_RANGES] == SAID["readable_ranges"]
    # Inclusive and in rising order, which the walk through them relies on.
    flat = [edge for r in _opaque.READABLE_RANGES for edge in r]
    assert all(low <= high for low, high in _opaque.READABLE_RANGES) and flat == sorted(flat)


@pytest.mark.parametrize("vector", VECTORS, ids=[f"{i:02d}-{'yes' if v['opaque'] else 'no'}" for i, v in enumerate(VECTORS)])
def test_every_vector_gets_the_servers_answer(vector):
    # The unit first: a copy that counts something other than code points fails here before anything else.
    assert len(vector["text"]) == vector["length"] == len(_opaque._code_points(vector["text"])), vector["name"]
    assert looks_opaque(vector["text"]) is vector["opaque"], vector["name"]


def text_of(name):
    (vector,) = [v for v in VECTORS if v["name"].startswith(name)]
    return vector["text"]


def test_half_a_character_is_one_character_and_outside():
    text = text_of("120 first halves")
    halves = [c for c in text if 0xD800 <= ord(c) <= 0xDBFF]
    assert len(halves) == 120 and len(text) == 220 and looks_opaque(text) is True
    with pytest.raises(UnicodeEncodeError):
        text.encode("utf-8")
    # Second halves alone, as Python writes bytes it could not decode ("surrogateescape"): a binary file read as text.
    assert looks_opaque(bytes(range(128, 256)).decode("utf-8", "surrogateescape") * 2) is True


def test_two_halves_held_apart_are_read_as_the_one_character_they_spell():
    # The reference cannot hold them apart. 150 emoji are 150 characters and too short, however Python came to hold them.
    emoji = text_of("150 emoji")
    apart = emoji.encode("utf-16-le").decode("utf-16-le", "surrogatepass")
    split = "".join(chr(0xD800 + ((ord(c) - 0x10000) >> 10)) + chr(0xDC00 + ((ord(c) - 0x10000) & 0x3FF)) for c in emoji)
    assert apart == emoji and len(split) == 300 and split != emoji
    assert _opaque._code_points(split) == [ord(c) for c in emoji] and looks_opaque(split) is looks_opaque(emoji) is False
    # A second half and then a first half are no pair: two characters, each outside.
    assert _opaque._code_points("\udc00\ud800") == [0xDC00, 0xD800] and _opaque._code_points("a\ud83d") == [0x61, 0xD83D]
    assert looks_opaque("\udc00" * 200) is True and looks_opaque("\ud800" * 200) is True
    # And in a row of them a first half takes the second half that follows it, as the reference would: 101 characters, too short.
    assert len(_opaque._code_points("\udc00\ud800" * 100)) == 101 and looks_opaque("\udc00\ud800" * 100) is False


def test_a_digit_is_0_to_9_and_a_letter_of_a_run_is_ascii():
    # What Python's own tests would say yes to, and the reference does not.
    assert "\u0663".isdigit() and "\uff13".isdigit() and "\u00b2".isdigit() and "\u0416".isalpha() and "\uff21".isalnum()
    for code in (0x0663, 0xFF13, 0x00B2, 0x0416, 0xFF21, 0x00E9):
        assert not _opaque._is_digit(code) and not _opaque._is_ascii_letter(code) and not _opaque._in_run(code)
    assert [c for c in range(0x80) if _opaque._in_run(c)] == sorted(map(ord, "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/-_="))
    assert looks_opaque("\u0416" * 300) is False and looks_opaque("\uff21\uff13" * 150) is False and looks_opaque("Zh3" * 100) is True


@pytest.mark.parametrize("piece,said", [("0.25", True), ("-3.5e-7", True), ("1e-05", True), ("+2.50E-3", True), ("1e5", True), ("7", False), ("-7", False), (".5", False), ("1.", False), ("1.2.3", False), ("inf", False), ("-inf", False), ("nan", False), ("Infinity", False), ("1_0.5", False), ("0x1f", False), ("1e", False), ("1e+", False), ("1.e5", False), ("+", False), ("", False), ("1.5f", False), (" 1.5", False), ("\u0661.\u0665", False), ("\uff11.\uff15", False), ("1,5", False)])
def test_a_decimal_is_what_the_reference_says_and_not_what_float_takes(piece, said):
    assert _opaque._is_decimal([ord(c) for c in piece]) is said


def test_float_would_take_more_than_the_reference_does():
    for piece in ("7", ".5", "1.", "inf", "nan", "1_0.5", "\u0661.\u0665", " 1.5"):
        float(piece)
        assert _opaque._is_decimal([ord(c) for c in piece]) is False


def test_pieces_are_parted_by_the_ten_characters_the_reference_names_and_no_other():
    assert [c for c in range(0x3000 + 1) if _opaque._parts(c)] == sorted(map(ord, " \t\n\r,;[]()"))
    # str.split would also part at these, and the reference does not: 40 decimals parted by them are one piece.
    for space in ("\u00a0", "\x0b", "\x0c", "\u2028", "\u3000"):
        assert len(space.join(["0.125"] * 40).split()) == 40 and looks_opaque(space.join(["0.125"] * 40)) is False
    assert looks_opaque(" ".join(["0.125"] * 40)) is True


def test_only_text_is_taken():
    for not_text in (b"QUJD" * 100, None, 7, ["QUJD"] * 100):
        with pytest.raises(TypeError, match="takes text"):
            looks_opaque(not_text)  # type: ignore[arg-type]
    assert looks_opaque("") is False and overwing.looks_opaque is looks_opaque


def test_the_docstring_says_what_it_is_for_and_what_it_gets_wrong():
    doc = " ".join(looks_opaque.__doc__.split())
    for said in ("on its own side", "never leaves the sender", "inline as base64", "checksums", "presigned URL", "GeoJSON", "column of prices", "box-drawing", "only on the places where agents write to each other"):
        assert said in doc, said
    assert "neuralese" not in doc.lower()


# ---- the README ----

README = (Path(__file__).resolve().parent.parent / "README.md").read_text()
SAID_OF_IT = "Agents can pass each other material no person can read: an encoded blob, an array of numbers, a model's own vectors. Radar cannot read the artifact and cannot say what it holds or whether it is harmful. It says that agents passed material between them that the account's own sender could not read, in a place where that was not usual. The finding is off until you switch it on, recommends no action and accuses nobody. More: https://overwing.ai/radar/neuralese"


def test_the_readme_says_of_unreadable_material_what_may_be_said_and_no_more():
    assert f"### Unreadable material between agents (neuralese)\n\n{SAID_OF_IT}\n" in README
    # The word is in the heading and the address, and nowhere is Radar said to do anything to it.
    said = [line for line in README.splitlines() if "neuralese" in line.lower()]
    assert len(said) == 2 and README.lower().count("neuralese") == 2
    for line in said:
        for claim in ("detect", "stop", "read neuralese", "reads neuralese", "decod", "prevent", "catch", "block"):
            assert claim not in line.replace(SAID_OF_IT, "").lower(), (claim, line)


def test_the_readmes_example_sets_the_label_and_sends_nothing_of_the_text():
    import re

    (block,) = re.findall(r"```python\n(from overwing import looks_opaque.*?)```", README, re.S)
    assert len([line for line in block.splitlines() if line.strip()]) == 5
    for text, labelled in ((text_of("600 characters of base64"), True), (text_of("prose, English"), False)):
        sent = []
        exec(block, {"key": "notes/handoff.bin", "now": "2026-12-09T12:00:00Z", "text": text, "radar": type("R", (), {"send_events": staticmethod(sent.append)})})
        ((event,),) = sent
        assert (event.get("metadata") == {"opaque": True}) is labelled and ("metadata" in event) is labelled
        assert text not in json.dumps(event) and text[:40] not in json.dumps(event)
