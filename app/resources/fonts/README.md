# Bundled fonts

my-cm draws all of its text with these files, compiled into the executable through Qt's
resource system (`app/build.rs`) and registered at start (`app/cpp/qtglue.cpp`); no font is
taken from the system (`docs/DESIGN.md`, "Type"). Only the weights the type table of
`docs/DESIGN.md` uses are here: Ubuntu Sans 400, 500 and 600; Ubuntu Sans Mono 400 and 500.

Licence: the Ubuntu Font Licence, version 1.0, in `LICENCE.txt`, with the copyright and
trademark notices that come with it (`COPYRIGHT.txt`, `TRADEMARKS.txt`). The files are
unmodified copies of Canonical's official releases.

| File | Taken from |
| --- | --- |
| `UbuntuSans-Regular.ttf`, `UbuntuSans-Medium.ttf`, `UbuntuSans-SemiBold.ttf` | `UbuntuSans-fonts-1.006/ttf/` |
| `LICENCE.txt`, `COPYRIGHT.txt`, `TRADEMARKS.txt` | `UbuntuSans-fonts-1.006/` |
| `UbuntuSansMono-Regular.ttf`, `UbuntuSansMono-Medium.ttf` | `Ubuntu-Sans-Mono-fonts-v1.100/fonts/ttf/` (its `LICENCE.txt` is the same file, byte for byte) |

The release archives and their SHA-256:

| Archive | SHA-256 |
| --- | --- |
| <https://github.com/canonical/Ubuntu-Sans-fonts/releases/download/v1.006/UbuntuSans-fonts-1.006.zip> | `20aa7af47beaa6d64327782f7bf60df375edeedbdee2fe407e0bf9721890fb83` |
| <https://github.com/canonical/Ubuntu-Sans-Mono-fonts/releases/download/v1.100/Ubuntu-Sans-Mono-fonts-v1.100.zip> | `0e459ed18b552190971561b3e474d0c4583db40483debf9e951321c2a1c2dec8` |

The files themselves:

| File | SHA-256 |
| --- | --- |
| `UbuntuSans-Regular.ttf` | `74f238be44ac5e2ad41021f0b4acc5ccc66f585d06c36b22931319d9751d50ea` |
| `UbuntuSans-Medium.ttf` | `178cd7158a886ffb4c5ded4fe548a9b9f8dbad6bfa327d8466974db1cc7933d0` |
| `UbuntuSans-SemiBold.ttf` | `b0930ffaa33588438a2f45fae3fdf779ec2c0ffd1b71ac4e9b80baf36734e13e` |
| `UbuntuSansMono-Regular.ttf` | `f2cf9d80e5f4dc4fff6b42ba993dfb3ddcb8ebaf358ef516b9c36a6fd407e04b` |
| `UbuntuSansMono-Medium.ttf` | `bdf75a11165d6b403686c25575bbf29c90504d856d43712ef8ffc5eeea856833` |
| `LICENCE.txt` | `2f0015108d68627bd788d313f529c21ff4da2c2c42a5e1f3883acc83480f9002` |
| `COPYRIGHT.txt` | `7157a91522724ce079ddfa533a1b1025e31d3b227e194cf8d801593ba6929147` |
| `TRADEMARKS.txt` | `e8119cf38bda67ffbf5cdd59aabf2bcaf02033b42f6d591cf3704a147a57ed2d` |

Static files rather than the variable ones: each weight renders exactly as designed, without
depending on how a Qt version matches weights to a variable font's named instances.

To check them again:

```bash
sha256sum app/resources/fonts/*.ttf app/resources/fonts/*.txt
```
