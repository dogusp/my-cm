# The width glibc wcwidth(3) gives each sample of src/bin/unicode.rs, per code point and summed.
# Run with: python3 -I tools/glibc_wcwidth.py
import ctypes, locale, sys
locale.setlocale(locale.LC_ALL, "C.UTF-8")
libc = ctypes.CDLL("libc.so.6")
libc.wcwidth.restype = ctypes.c_int
samples = [("ASCII","abc"),("CJK ideographs","漢字"),("Hangul syllable","한"),("Hangul conjoining jamo","\u1100\u1161\u11A8"),("Turkish dotted/dotless i","İıiI"),("Turkish letters","ĞğŞşÇçÖöÜü"),("i + combining dot above","i\u0307"),("e + combining acute","e\u0301"),("a + 3 combining marks","a\u0301\u0308\u0323"),("emoji (wide)","😀"),("emoji ZWJ family","👩\u200d👩\u200d👧"),("emoji skin tone","👍🏽"),("flag (regional indicators)","🇹🇷"),("heart + VS16","\u2764\ufe0f"),("keycap 1","1\ufe0f\u20e3"),("text-default + VS15","\u231a\ufe0e"),("zero width space","a\u200bb"),("soft hyphen","a\u00adb"),("ambiguous (Greek alpha, arrow)","α→"),("Devanagari conjunct","क्षि")]
for l,s in samples:
    ws=[libc.wcwidth(ctypes.c_wchar(c)) for c in s]
    print(f"{l}\t{sum(max(0,w) for w in ws)}\t{ws}")
