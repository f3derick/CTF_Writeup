# 📝 WRITEUP: Silent Room (CSCV 2026)

## 📌 Thông tin challenge
- Tên: Silent Room
- Điểm: 500
- Thể loại: Forensics
- Mô tả: Cô gái 17 tuổi tên A bỏ nhà đi. Gia đình báo công an. Bạn được cung cấp ảnh trích xuất từ máy tính của A để tìm vị trí hiện tại. Xác định phòng, khách sạn, tỉnh/thành phố. Flag nằm trong chính ảnh bằng chứng.
- File: SilentRoom_public.7z (SHA256: 5F8BA81E229CB6E1F90F503D3C2530DACCB27FCC6871053BCBF631B9377D59EA)
- Flag format: CSCV2026{.*}
![Silent Room - CSCV 2026 challenge](/CSCV/assets/silentroom.png)

## 🗂️ Bước 1: Giải nén và nhận diện artifacts

```bash
7z x SilentRoom_public.7z
ls -la
```

Kết quả:

```text
evidence_acquire.log
evidence.E01          ← Ảnh đĩa EnCase 2GB
evidence.E01.txt      ← Metadata của ảnh đĩa
README.txt
SHA256SUMS.txt
```

Xác minh hash:

```bash
sha256sum -c SHA256SUMS.txt
# Tất cả OK
```

Đọc metadata:

```bash
cat evidence.E01.txt
```

Thông tin quan trọng:
- Case: CSCV Jeopardy 2026
- Description: Silent Room synthetic laptop evidence
- OS: Linux (dùng để tạo ảnh)
- Media: fixed disk, 2.0 GiB
- Filesystem: NTFS (sẽ thấy sau)

## 🗂️ Bước 2: Chuyển E01 → RAW và phân tích phân vùng

Vì gặp vấn đề permission với /mnt, chuyển thẳng E01 sang RAW:

```bash
ewfexport evidence.E01 -t evidence.raw -f raw
# File tạo ra: evidence.raw.raw (do tool tự thêm đuôi)
```

Xem phân vùng:

```bash
fdisk -l evidence.raw.raw
```

Kết quả:

```text
Device            Boot Start     End Sectors  Size Id Type
evidence.raw.raw1        128 4192255 4192128    2G  7 HPFS/NTFS/exFAT
```

→ Phân vùng NTFS bắt đầu tại sector 128 (offset = 128 × 512 = 65536).

Mount:

```bash
mkdir -p mount/disk
sudo mount -o ro,loop,offset=65536 evidence.raw.raw mount/disk
ls -la mount/disk/
```

Kết quả:

```text
System Volume Information
Users
Windows
```

→ Đây là ổ đĩa Windows, user chính là A.

## 🗂️ Bước 3: Khám phá dữ liệu user A

```bash
ls -la mount/disk/Users/A/
```

Tìm file đáng ngờ:

```bash
find mount/disk/Users/A/ -type f 2>/dev/null | grep -iE "booking|notice|ticket|chat|proof|thumb"
```

Kết quả nổi bật:

```text
Users/A/Downloads/booking_BAB_403_receipt.html       ← Hóa đơn (nghi giả)
Users/A/Downloads/notice_217.pdf                     ← PDF "công an" (nghi lừa đảo)
Users/A/AppData/Roaming/ChatApp/msg_cache.db         ← Chat log
Users/A/AppData/Roaming/ChatApp/Local State          ← Config ChatApp
Users/A/AppData/Local/Programs/ChatApp/resources/app.bundle.js  ← Code app
Users/A/Pictures/Camera Roll/IMG_20260801..13_personal.jpg     ← 13 ảnh
Users/A/AppData/Local/Microsoft/Windows/Explorer/thumbnail_cache_hint.txt
```

## 🗂️ Bước 4: Đọc các file text và nhận diện mồi nhử

### 4.1. Hóa đơn booking (MỒI NHỬ)

```bash
cat mount/disk/Users/A/Downloads/booking_BAB_403_receipt.html
```

Nội dung:

```text
Property: Babarian Hotel
Room: 403
Province: Da Nang
Reservation code: BAB-403DN
```

⚠️ Cảnh báo: Hint thumbnail_cache_hint.txt nói:

"The useful preview was deleted from Downloads and should be recovered from deleted files or the Recycle Bin rather than trusted from chat text."

→ Hóa đơn này có thể là giả để đánh lạc hướng.

### 4.2. PDF "notice_217" (LỪA ĐẢO)

```bash
pdftotext mount/disk/Users/A/Downloads/notice_217.pdf - | head -40
```

Nội dung: "Thông báo yêu cầu xác minh khẩn" giả danh công an, yêu cầu:
- Giữ camera, không tắt
- Không liên lạc gia đình
- Liên hệ qua secure-gov-finance.example/notice/217
- Số hiệu: VPF-73, case: FI-217/2026

→ Đây là lừa đảo qua video call giả công an (điển hình).

### 4.3. ChatApp config

```bash
cat mount/disk/Users/A/AppData/Roaming/ChatApp/Local\ State
```

```json
{
  "profile": {
    "activePeer": "fi-operator-73",
    "caseId": "FI-217",
    "database": "msg_cache.db"
  }
}
```

→ Peer: fi-operator-73, Case: FI-217.

## 🗂️ Bước 5: Giải mã chat log (AES-256-CBC)

### 5.1. Tìm thuật toán mã hóa trong app.bundle.js

```bash
grep -iE "aes|key|iv|decrypt|secret|passphrase" "mount/disk/Users/A/AppData/Local/Programs/ChatApp/resources/app.bundle.js"
```

Kết quả:

```javascript
const ChatAppCrypto = {
  kid: "chatapp-web-v2",
  deriveKey: function(peer, caseId) {
    return crypto.createHash("sha256")
      .update([this.kid, peer, caseId].join("|"), "utf8")
      .digest()
  },
  decryptBody: function(body, peer, caseId) {
    const m = JSON.parse(body);
    const d = crypto.createDecipheriv("aes-256-cbc",
      this.deriveKey(peer, caseId),
      Buffer.from(m.iv, "base64"));
    return Buffer.concat([d.update(Buffer.from(m.ct, "base64")), d.final()]).toString("utf8")
  }
}
```

Công thức key:

```text
Key = SHA256("chatapp-web-v2|fi-operator-73|FI-217")
```

### 5.2. Script giải mã chat

```python
import sqlite3, hashlib, base64, json
from Crypto.Cipher import AES

kid = "chatapp-web-v2"
peer = "fi-operator-73"
caseId = "FI-217"

key = hashlib.sha256(f"{kid}|{peer}|{caseId}".encode()).digest()

conn = sqlite3.connect("mount/disk/Users/A/AppData/Roaming/ChatApp/msg_cache.db")
cur = conn.cursor()
cur.execute("SELECT id, direction, body FROM messages ORDER BY id")

for mid, direction, body in cur.fetchall():
    m = json.loads(body)
    iv = base64.b64decode(m["iv"])
    ct = base64.b64decode(m["ct"])
    cipher = AES.new(key, AES.MODE_CBC, iv)
    pt = cipher.decrypt(ct)
    pad = pt[-1]
    pt = pt[:-pad].decode("utf-8", errors="replace")
    print(f"[{mid}] {direction}: {pt}")
```

### 5.3. Nội dung 15 tin nhắn (đã giải mã)

| ID | Hướng | Nội dung |
| --- | --- | --- |
| 1 | in | Em không được để lại lời nhắn. Nếu gia đình biết, hồ sơ sẽ chuyển sang mức khẩn cấp. |
| 2 | in | Họ tên, trường học, CCCD cũ và địa chỉ nhà của em đều nằm trong hồ sơ FI-217. Đừng thử thách hệ thống. |
| 3 | in | Nếu tắt camera, gọi cho bố mẹ, hoặc rời màn hình quá 30 giây, biên bản sẽ ghi là tự ý cản trở điều tra. |
| 4 | in | Em chỉ có một cách chứng minh trong sạch: làm đúng từng bước và giữ im lặng cho đến khi có lệnh mới. |
| 5 | in | Tài khoản của em đang bị đồng bộ với ví trung gian. Một thao tác sai sẽ khóa tài sản của cả gia đình. |
| 6 | in | Mở vé xe, xác nhận PNR rồi ghi nhớ. PNR là một phần khóa đối chiếu, không đọc cho ai. |
| 7 | in | Sau khi xem xong vé và booking, xóa file tải về. Không cần xóa trình duyệt. |
| 8 | in | Nếu có ai hỏi, nói em đang ra sân bay. Không đi theo điểm đỗ nếu chưa có lệnh mới. |
| 9 | in | Ảnh đặt phòng cũ chỉ là bản chụp tại thời điểm đó. Trạng thái trong hệ thống mới là lệnh hợp lệ. |
| 10 | out | Em run quá, em làm sai thì có bị bắt không? |
| 11 | in | Bình tĩnh và làm nhanh. Em đang được đánh dấu là hợp tác, đừng đổi trạng thái từ xác nhận sang khẩn cấp. |
| 12 | out | Em đã xóa vé và ảnh booking rồi. |
| 13 | in | Chỉ làm theo mã còn hiệu lực trong trang đặt phòng. Đừng tin ảnh chụp cũ nếu hệ thống đã cập nhật. |
| 14 | in | Ảnh chứng minh cuối đã khóa theo XOR bằng chuỗi đối chiếu. Nếu máy không mở được, tìm CyberChef và dùng key UTF-8. |
| 15 | in | Thứ tự chuỗi đối chiếu: Mã PNR vé xe\|trạng thái đặt phòng bằng chữ\|Số phòng\|tên nơi ở viết liền\|tỉnh thành viết liền. |

→ Tin nhắn 15 chính là công thức tạo key XOR để giải mã ảnh proof cuối.

## 🗂️ Bước 6: Tìm các file bằng chứng đã khôi phục

Sử dụng photorec để khôi phục file từ ổ đĩa:

```bash
photorec evidence.raw.raw
# Chọn: evidence.raw.raw1 → [Other] → thư mục recovered → C
```

Kết quả trong recup_dir.1/:

```text
f0032240_notice_217.pdf           ← PDF lừa đảo
f0031672.png                      ← Ảnh vé tàu (1100x640)
f0031800.png                      ← Ảnh booking (1120x760)
f0032888.lnk, f0032896.lnk...     ← Shortcut files
```

Hai file PNG quan trọng:
- f0031672.png (1100x640): Vé tàu NorthStar Express
- f0031800.png (1120x760): Xác nhận đặt phòng Hana River Side

### 6.1. Phân tích ảnh vé tàu NorthStar Express
- Passenger: A
- Route: Hà Nội (Mỹ Đình) → Đà Nẵng Central Bus Terminal
- Depart: 2026-08-20 07:25
- ETA: 2026-08-20 18:45
- Coach: DN-1842
- PNR: NSE1842 ← dùng làm key XOR

### 6.2. Phân tích ảnh xác nhận Hana River Side
- Property: Hana River Side
- Province/City: Da Nang
- Reservation: HSR-260820-0401
- Check-in: 2026-08-20 19:00 - 22:00
- Booking token: R8QK-72M-19

⚠️ Preview ghi chú: "Room is assigned in the active reservation state, not in this preview."
→ Số phòng thật không có trong preview này, phải tìm ở nơi khác.

## 🗂️ Bước 7: Phân tích Chrome cache để tìm file proof

### 7.1. Đọc SQLite từ Chrome cache (khôi phục được)

```bash
sqlite3 recup_dir.1/f0032032.sqlite ".dump"
```

Phát hiện các URL quan trọng:

```text
stayhub.example/reservation/HSR-260820-0401               ← Booking thật
stayhub.example/reservation/BAB-403DN                     ← Booking giả
northstar-booking.example/ticket/NSE1842                  ← Vé tàu
secure-gov-finance.example/notice/217                     ← Lừa đảo
```

Và downloads:

```text
C:\Users\A\Downloads\booking_HSR_260820_preview.png       ← Preview (đã xóa)
```

### 7.2. Tìm file XOR trong Chrome cache

```bash
ls -la "mount/disk/Users/A/AppData/Local/Google/Chrome/User Data/Default/Cache/Cache_Data/"
```

File đáng ngờ:
- f_000088 (281B) - Metadata
- f_000089 (57289B) - Data (bị XOR)

### 7.3. Đọc metadata file f_000088

```bash
cat ".../f_000088"
```

Kết quả:

```text
proof-cache-metadata
object=f_000089
content=image/png after byte transform
tool_hint=GCHQ public chef
operation=XOR
key_format=UTF-8
key_recipe=decrypt ChatApp messages before building the XOR key
note=the cache metadata only identifies the protected object and transform
```

→ File f_000089 là ảnh PNG bị XOR, key được xây dựng từ nội dung chat (theo công thức tin nhắn [15]).

## 🗂️ Bước 8: Xây dựng key XOR và giải mã ảnh

### 8.1. Công thức key (từ tin nhắn [15])

```text
key = PNR | status | room | hotel | province
    = NSE1842 | confirmed | 401 | HanaRiverSide | DaNang
```

Chi tiết từng trường:
- PNR: NSE1842 (từ vé NorthStar Express)
- Status: confirmed (chữ thường — quan trọng!)
- Room: 401 (được brute-force, xem bước 8.2)
- Hotel: HanaRiverSide (viết liền)
- Province: DaNang (viết liền)

### 8.2. Brute-force số phòng

Vì số phòng không có trong preview, brute-force từ 1-999:

```python
with open(".../f_000089", "rb") as f:
    enc = f.read()

PNG_MAGIC = bytes.fromhex("89504e470d0a1a0a")
PNG_IHDR = b"IHDR"

def xor(data, key):
    return bytes(b ^ key[i % len(key)] for i, b in enumerate(data))

for room_num in range(1, 1000):
    for room in [str(room_num), f"{room_num:03d}"]:
        for status in ["CONFIRMED", "confirmed", "Confirmed"]:
            key = f"NSE1842|{status}|{room}|HanaRiverSide|DaNang".encode()
            dec = xor(enc, key)
            if dec[:8] == PNG_MAGIC and dec[12:16] == PNG_IHDR:
                print(f"[+] MATCH: room={room}, status={status}")
                with open(f"proof_{room}.png", "wb") as f:
                    f.write(dec)
```

Kết quả: room=401, status=confirmed (chữ thường).

### 8.3. Giải mã ảnh proof

```python
with open(".../f_000089", "rb") as f:
    enc = f.read()

key = b"NSE1842|confirmed|401|HanaRiverSide|DaNang"
dec = bytes(b ^ key[i % len(key)] for i, b in enumerate(enc))

with open("proof_flag.png", "wb") as f:
    f.write(dec)
```

Mở ảnh proof_flag.png:

```bash
xdg-open proof_flag.png
```

## 🏁 Bước 9: FLAG


Ảnh proof_flag.png hiển thị:
![proof_flag.png](/CSCV/assets/for1_flag.png)
```text
LOCATION CONFIRMATION STILL

┌─────────────────────────────┐
│                             │
│    401                      │
│    Hana River Side          │
│    Da Nang                  │
│                             │
└─────────────────────────────┘

Recovered note on room desk
Victim A located.
Family notified.

┌──────────────────────────────────────────────────────┐
│ CSCV2026{F04nd_h3r_4t_401_HanaRiverSide_DaNang_      │
│ fm0923812}                                           │
└──────────────────────────────────────────────────────┘

case media id: fm0923812
```

### 🎯 FLAG:

```text
CSCV2026{F04nd_h3r_4t_401_HanaRiverSide_DaNang_fm0923812}
```

Giải thích flag:
- F04nd_h3r = "Found her" (leet: 0=o, 4=a, 3=e)
- 4t = "at"
- 401 = số phòng thật
- HanaRiverSide = khách sạn thật
- DaNang = tỉnh/thành phố
- fm0923812 = case media id (xuất hiện ở cuối ảnh)

## 📚 Tổng kết kỹ thuật sử dụng

| Bước | Kỹ thuật | Công cụ |
| --- | --- | --- |
| 1 | Trích xuất ảnh đĩa EnCase | ewfexport |
| 2 | Phân tích phân vùng | fdisk |
| 3 | Mount NTFS | mount -o loop,offset= |
| 4 | Khôi phục file đã xóa | photorec |
| 5 | Đọc SQLite | sqlite3 |
| 6 | Giải mã AES-256-CBC | Python pycryptodome |
| 7 | Brute-force XOR key | Python |
| 8 | Đọc flag từ ảnh | xdg-open |


