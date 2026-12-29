# GTA6 PC Setup | VCS Passport 2026

| Thông tin | Chi tiết |
|---|---|
| Competition | VCS Passport 2026 |
| Category | Reverse Engineering / Malware Analysis |
| Challenge | GTA 6 (GTA6 PC Setup) |
| Points | 500 |
| Difficulty | Medium |
| Flag | Not recovered |

## Challenge Description

![GTA 6 - VCS Passport 2026](/VCS_Passport2026/assets/GTA6.png)

> A friend ran a malicious GTA6 free setup online that encrypted their system. They've given you the malicious binary and a very important encrypted file, maybe it's not over for them yet. Help them recover their precious file.

**Archive password:** `infected`

## 1. Overview

Mục tiêu điều tra là phân tích installer, xác định cơ chế giải mã payload và khôi phục flag. Hiện chưa giải mã được `data` hoặc `flag.txt.04160`. Installer và payload không được thực thi trên máy thật.

## 2. Artifact Identification

`GTA6_PCSetup.exe` là Inno Setup installer. Sau khi tách, ba thành phần đáng chú ý nằm trong `/tmp/opencode/ctf-gta6-extract/app/`:

| Artifact | Phát hiện |
|---|---|
| `colorcpl.exe` | Import `colorui.dll!LaunchColorCpl` |
| `colorui.dll` | DLL có luồng điều khiển bị làm rối |
| `data` | 327.000 byte Base64 |
| `flag.txt.04160` | File mã hóa 56 byte |

```bash
file GTA6/GTA6_PCSetup.exe /tmp/opencode/ctf-gta6-extract/app/*
rabin2 -i /tmp/opencode/ctf-gta6-extract/app/colorcpl.exe
```

Nhánh DLL attach gọi hàm tại `0x1800016c0`. Sau khi decode Base64 trong bộ nhớ, `data` còn 245.248 byte có entropy rất cao. Đây chưa phải payload đã giải mã.

## 3. Cryptographic Analysis

DLL chứa AES S-box tại `0x180108f90`. Hàm `0x1800f8c70` sử dụng AES để XOR buffer theo nonce tám byte và bộ đếm. Năm wrapper xử lý các vùng nhúng trong DLL với kích thước lần lượt là 249, 316, 240, 255 và 559 byte.

Các vùng này không phải buffer `data` 245.248 byte. Do đó chưa có cơ sở sử dụng khóa hoặc nonce của chúng để giải mã `data`. Hàm tại `0x1800f9720` có đặc điểm giống ChaCha, nhưng chưa xác định được cipher thực sự của `data`.

## 4. Unicorn Emulation

DLL được ánh xạ tại ImageBase; dữ liệu sau Base64 được ánh xạ dưới dạng byte trơ tại địa chỉ giả lập. Địa chỉ này không đại diện cho buffer thực của loader.

Kết quả quan sát từ script thăm dò `gta6_dispatch_probe.py`:

| Call site | Index | Table | Entry | Target |
|---|---|---|---|---|
| `0x18000507a` | `0xa8` | `0x180108880` | `0x180108dc0` | `0x18001f0b0` |
| `0x1800f8be7` | `0x88` | `0x180108880` | `0x180108cc0` | `0x1800a8791` |

Luồng giả lập dừng tại:

```asm
18007783b  mov rcx, qword ptr [rdx+rcx*8]
18007783f  movzx ecx, word ptr [rcx]
```

Tại lệnh đầu tiên, `rcx=0x16` và phần tử bảng trên stack được chọn bằng 0. Lệnh kế tiếp dereference con trỏ null. Điều này cho thấy trạng thái giả lập còn thiếu, không chứng minh DLL sẽ gặp lỗi tương tự khi chạy thật. Chưa quan sát được call site mở hoặc đọc `data`.

## 5. Hypotheses and Negative Findings

### 5.1. Encrypted flag structure

`flag.txt.04160` dài 56 byte. Tám byte đầu là `28 00 00 00 00 00 00 00`, tương ứng giá trị little-endian 40. 48 byte còn lại chưa được giải mã. Chỉ dựa vào kích thước không thể xác định AES-CBC, CTR hay ChaCha.

### 5.2. MachineGuid

Không tìm thấy `MachineGuid`, `Cryptography` hoặc GUID đã kiểm tra trong DLL và dữ liệu sau Base64, kể cả ASCII, UTF-16LE và dạng byte GUID. Kết quả âm tính không loại trừ khả năng chuỗi bị che giấu.

### 5.3. Threat Intelligence comparison

[Báo cáo ESET về chiến dịch Lazarus](https://www.welivesecurity.com/2022/09/30/amazon-themed-campaigns-lazarus-netherlands-belgium) mô tả một mẫu khác có sử dụng COLORCPL.EXE và COLORUI.DLL.

SHA-1 DLL challenge: `3e44c12a6b3b7e285d86835df073fd8f1d708189`. Hash này khác mẫu trong báo cáo (`569234ed...`). Theo ghi chú điều tra, thử nghiệm công thức XOR của mẫu ESET không tạo ra PE header ở đầu `data`. Không thể suy ra hai mẫu dùng chung khóa hoặc tham số, cũng không đủ bằng chứng quy kết challenge cho Lazarus.

## 6. Investigation Status

| Hạng mục | Trạng thái |
|---|---|
| Installer identification | Đã nhận diện |
| Base64 decoding | Đã thực hiện |
| Embedded cryptographic routines | Đã nhận diện một phần |
| Indirect dispatch | Quan sát được hai target trong emulator |
| Loader initialization | Chưa hoàn thiện |
| Payload decryption | Chưa xác thực |
| Flag recovery | Chưa hoàn thành |

## 7. Remaining Questions

Cần xác minh metadata của installer, trạng thái khởi tạo còn thiếu, mối liên hệ giữa các routine mật mã và artifact `data`, cũng như ý nghĩa thực sự của trường giá trị 40 trong file mã hóa. Chưa có đủ bằng chứng để kết luận về plaintext hoặc flag.

## 8. Lessons Learned

- Phân biệt decoding với decryption.
- Không đồng nhất khóa của vùng nhúng với khóa của payload ngoài DLL.
- Kết quả emulator phụ thuộc trạng thái khởi tạo.
- Tương đồng với threat intelligence không đủ để xác nhận cùng mẫu hoặc cùng threat actor.
- Ghi nhận cả kết quả âm tính và giới hạn của bằng chứng.

**Final flag:** Not recovered.
