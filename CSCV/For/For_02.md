# WRITEUP: From Update To Encrypt (CSCV 2026)

## 📌 Thông tin challenge

- **Tên:** From Update To Encrypt
- **Điểm:** 100
- **Solves:** 136 (tại thời điểm chụp ảnh)
- **Thể loại:** Forensics / DFIR / Malware Analysis
- **Flag format:** `CSCV2026{.*}`

![From Update To Encrypt - Challenge](/CSCV/assets/fromupdatetoencrypt.png)

Nhân viên VuVT chạy một chương trình update, sau đó máy tính bị mã hóa. SOC thu thập dữ liệu từ máy gặp sự cố để điều tra nguyên nhân và tìm thông tin cần thiết nhằm khôi phục kết quả cuối cùng.

## 🗂️ Bước 1: Giải nén và nhận diện artifacts

```bash
7z x VuVT.7z
```

| Artifact | Kích thước | Ý nghĩa |
|---|---|---|
| `mem.raw` | ~2 GB | Memory dump |
| `network.pcapng` | ~3.5 MB | Network traffic |
| `sysmon.evtx` | ~6.3 MB | Sysmon Event Log |
| `Users/` | — | User profiles (user chính: `bkav`) |
| `LocaleMetaData/` | — | `sysmon_1033.MTA` |

Các artifact cho phép đối chiếu dữ liệu trên đĩa, tiến trình trong bộ nhớ, nhật ký hệ thống và lưu lượng mạng.

## 🗂️ Bước 2: Phát hiện malware trong Downloads

Thư mục đáng chú ý:

```text
Users/bkav/Downloads/UpdateX7A91C/
```

| File | Nhận định |
|---|---|
| `7z2409-x64.exe` | 7-Zip hợp lệ |
| `explorer.exe` | ~6 MB, timestamp bất thường (2103), nghi bị lợi dụng để ngụy trang |
| `key.exe` | UniKey hợp lệ |
| `system.exe` | 111 KB, debug build |
| `update.exe` | 166 KB, encryptor nghi vấn |
| `updater.exe` | 111 KB, SHA256 trùng `system.exe` |

PDB path của `system.exe`:

```text
C:\Users\DaKL\Downloads\Thuctap\ConsoleFile\Debug\ConsoleFile.pdb
```

Có thể kiểm tra hash bằng:

```bash
sha256sum Users/bkav/Downloads/UpdateX7A91C/{system,updater}.exe
```

SHA256 chung:

```text
865d090f874830adbc1ccb7382cad4d1b754622f40fb57aa2cc40b58614e25bc
```

Hai file có cùng hash, cho thấy chúng có nội dung giống nhau dù tên khác nhau.

## 🗂️ Bước 3: Static analysis — update.exe

Các strings và imports đáng chú ý:

```text
http://192.168.56.1:8080/api/check
.enc
C:\Users\Public\MetaData\Data
B:\update\Release\update.pdb
campaign
System Update
Update completed successfully!
Failed to delete original file
```

Các API thuộc `bcrypt.dll`:

```text
BCryptOpenAlgorithmProvider
BCryptGenerateSymmetricKey
BCryptEncrypt
BCryptDestroyKey
```

Những dấu vết này phù hợp với hành vi của một ransomware client: liên lạc với C2, mã hóa dữ liệu và tạo file có đuôi `.enc`. Các API BCrypt hỗ trợ giả thuyết sử dụng AES, nhưng riêng danh sách imports chưa đủ để xác nhận thuật toán, mode hoặc key.

## 🗂️ Bước 4: Sysmon và Memory Forensics

Tổng số Sysmon events ghi nhận: **3629**.

Kết quả process analysis từ Volatility:

| PID | PPID | Image | CreateTime | ExitTime |
|---|---|---|---|---|
| 6740 | 3164 | updater.exe | 2026-08-25 04:34:57 | 2026-08-25 04:35:01 |
| 2844 | 3164 | update.exe | 2026-08-25 04:35:05 | N/A |

```text
PID 3164
├── updater.exe (6740)
└── update.exe  (2844)
```

`updater.exe` chạy khoảng 4 giây; `update.exe` xuất hiện ngay sau đó và chưa có ExitTime trong kết quả cung cấp. Điều này phù hợp với giả thuyết updater là dropper và update là encryptor. Tuy nhiên, hai tiến trình có cùng PPID nên chưa thể kết luận updater trực tiếp tạo tiến trình update.

## 🗂️ Bước 5: Network Forensics

| Source | Destination | Vai trò |
|---|---|---|
| 192.168.56.10 | 192.168.56.1:1337 | HTTP file server (~3.3 MB) |
| 192.168.56.10 | 192.168.56.1:8080 | C2 check-in |

File server liên quan đến `server.py` và `UpdateX7A91C.7z`.

Hostname phía attacker: `1337DAKL`.

Endpoint check-in:

```text
http://192.168.56.1:8080/api/check
```

Response:

```json
{"campaign":"X7A91C","status":"ok"}
```

Campaign `X7A91C` trùng với tên thư mục update, tạo liên kết giữa artifact trên đĩa và network traffic. Response chỉ chứa thông tin xác nhận, không chứa key giải mã.

## 🗂️ Bước 6: Phân tích file mã hóa

Thư mục:

```text
Users/Public/MetaData/Data/
```

Các file:

```text
IMG_4288.jpeg.enc
IMG_4287.jpeg.enc
flag.jpeg.enc
hi.txt.enc
ptit.txt.enc
7z2409-x64.exe.enc
1337dakl.txt.enc
```

Cấu trúc file được ghi nhận:

```text
[8-byte magic: 1337DaKL][ciphertext]
```

File mục tiêu là `flag.jpeg.enc`. Magic header giúp nhận diện định dạng file mã hóa và liên hệ với hostname `1337DAKL`.

## 🗂️ Bước 7: Tìm key và phân tích khả năng decrypt

Quá trình điều tra đã thử các hướng sau:

1. Quét `mem.raw` tìm chuỗi hex dài 32 ký tự để thu thập ứng viên AES-128 key. Chưa xác nhận được key hợp lệ.
2. Tìm AES S-box trong bộ nhớ. Các vùng tìm được liên quan đến virtual account/GUID, chưa xác định được key trực tiếp.
3. Kiểm tra response từ `/api/check`. JSON chỉ chứa campaign và status.
4. Phân tích `1337dakl.txt.enc`: ciphertext dài 28 byte, không chia hết cho 16. Điều này gợi ý cần xem xét các mode không yêu cầu padding theo block như CTR, hoặc phép biến đổi khác như XOR; chưa đủ để xác định mode thực tế.

Hướng điều tra cuối cùng là correlate campaign, process timeline, metadata và network traffic trước khi decrypt.

## 🏁 Bước 8: Flag

Flag được cung cấp trong kết quả challenge:

```text
CSCV2026{c0rr3l4t3_b3f0r3_d3crypt}
```

Ý nghĩa: **Correlate before decrypt** — đối chiếu các nguồn bằng chứng trước khi giải mã.

## 📚 Tổng kết manh mối

| Manh mối | Giá trị |
|---|---|
| Attacker indicator | DaKL / 1337DaKL |
| Campaign | X7A91C |
| C2 check-in | 192.168.56.1:8080/api/check |
| File server | 192.168.56.1:1337 |
| Magic header | 1337DaKL |
| Metadata directory | `C:\Users\Public\MetaData\Data` |
| Encryptor nghi vấn | update.exe (PID 2844) |
| Dropper nghi vấn | updater.exe (PID 6740) |
| Target | flag.jpeg.enc |
| Encryption | BCrypt; nghi AES, mode chưa xác nhận |
