# Forensics 3: Res Impossibilis

- **Điểm**: 139
- **Solves**: 20
- **Thể loại**: Memory Forensics (Linux)
- **Trạng thái**: Partially Solved
- **Flag**: `cscv2026{answer1_answer2_answer3_answer4}` 

![Res Impossibilis challenge](/CSCV_2026/assets/resimpossibilis.png)

## 1. Tổng quan

SOC phát hiện hành vi bất thường từ một máy trạm Linux nội bộ. IR team đã cách ly host và thu thập memory image trước khi tắt máy. Nhiệm vụ: tái dựng cuộc tấn công và tìm các artifact trong memory.

4 câu hỏi cần trả lời:

1. Email address của tài khoản chứa malware?
2. SHA-256 hash của malware binary ban đầu chịu trách nhiệm thu thập file mục tiêu (lowercase)?
3. Password để mở archive tài liệu bị exfiltrate?
4. MD5 hash string hiển thị trong ảnh chụp bởi surveillance agent (lowercase)?

Flag format: `cscv2026{answer1_answer2_answer3_answer4}`

## 2. Artifacts

Giải nén `dist.zip`:

| File | Kích thước | Ý nghĩa |
|---|---|---|
| `mem.dmp` | ~8.6 GB | Linux memory dump |
| `network.pcapng` | ~1 GB | Network traffic |

## 3. Xác định kernel

```bash
strings -a mem.dmp | grep -E "Linux version [0-9]" | head -n 5
```

Kết quả:

```text
Linux version 5.14.0-22.el9.x86_64
```

→ CentOS Stream 9 / RHEL 9, kernel 5.14.0-22.

## 4. Phân tích network
### 4.1. TLS SNI đến Mega
```bash
tshark -r network.pcapng -Y "tls.handshake.extensions_server_name" \
  -T fields -e tls.handshake.extensions_server_name 2>/dev/null \
  | sort -u | grep -iE "mega|dropbox|drive|onedrive|anonfiles"
```

Kết quả cho thấy traffic đến nhiều host của Mega:

```text
g.api.mega.co.nz
gfs204n070.userstorage.mega.co.nz
gfs204n071.userstorage.mega.co.nz
gfs240n101.userstorage.mega.co.nz
gfs240n104.userstorage.mega.co.nz
gfs240n140.userstorage.mega.co.nz
gfs240n201.userstorage.mega.co.nz
gfs270n323.userstorage.mega.co.nz
gfs270n384.userstorage.mega.co.nz
jp.static.mega.co.nz
mcd270n310.karere.mega.nz
mcd270n34362.karere.mega.nz
mega.io
mega.nz
reqstat.api.mega.co.nz
```

→ MEGA là đích exfiltration nghi vấn; SNI chưa chứng minh việc upload thành công. Trong memory còn tìm thấy URL folder:

```text
mega.nz/fm/CL5xEIRR
```

### 4.2. Manh mối khác từ network
Traffic đến port 443 tới Mega.

Không có HTTP request rõ ràng (do HTTPS), nhưng SNI đủ để xác định đích đến.

## 5. Phân tích memory
### 5.1. Manh mối từ strings
```bash
strings -n 6 mem.dmp | grep -iE "\.py|python3|zip -P|7z -p|password|mega|curl|wget" | head -80
```

Các phát hiện quan trọng:

/tmp/documents_staging.zip — archive chứa tài liệu bị exfiltrate.

[+] Collection completed successfully: 39 files packed into /tmp/documents_staging.zip

.mega_transfer_audit.log — log theo dõi transfer Mega.

/tmp/_MEIoT9T1w/ — thư mục temp của PyInstaller bundle, chứa agent.py, Crypto/, lib-dynload/.

.frame_3625_1788885211.png — screenshot của surveillance agent.

7z2602-x64.exe — Tên executable 7-Zip xuất hiện trong memory; vai trò chưa được xác minh.

Browser: Cốc Cốc (org.coccoc.Coccoc.*) và Firefox (firefox-clean).

### 5.2. Bash history
Từ memory, tìm thấy chuỗi hành động:

```text
[centos@centosstream9 Downloads]$ chmod +x *
[centos@centosstream9 Downloads]$ ./kworker_daemon
...
[centos@centosstream9 Downloads]$ ./sys_audit_collector
[+] Collection completed successfully: 39 files packed into /tmp/documents_staging.zip
```

→ kworker_daemon và sys_audit_collector là hai binary malware. sys_audit_collector là binary chịu trách nhiệm thu thập file (pack 39 file vào /tmp/documents_staging.zip).

### 5.3. Incident note (decoy)
Trong memory có một "INCIDENT NOTE" chứa:

```text
URGENT - P1 INCIDENT NOTE:
Investigator: SysAdmin Team
We discovered unauthorized outbound connections on port 443 to Mega.co.nz.
Do NOT attempt to decrypt the file in /tmp/.cache_sys_bak.dat, as it contains an explosive self-destruct trigger.
The password to the cloud backup is: Winter2026!CorporateAccess#

Flag checkpoint verified (Base64 & Chunks):
PART_A: RkxBR3t0aDFzXzFzX3RoM19y
PART_B: MzRsX2ZsNGdfYzBuZjFybTM=
PART_C: ZF9ieV9jaDRsbF9tNGszcn0=
FULL_TOKEN_B64: RkxBR3t0aDFzXzFzX3RoM19yMzRsX2ZsNGdfYzBuZjFybTNkX2J5X2NoNGxsX200azNyfQ==
(Decoded: FLAG{th1s_1s_th3_r34l_fl4g_c0nf1rm3d_by_ch4ll_m4k3r})
```

Đây là decoy: flag FLAG{...} không đúng format cscv2026{...}. Tuy nhiên password Winter2026!CorporateAccess# có thể là password thật cho archive (cần xác nhận thêm).

### 5.4. Tracker metadata
Trong memory có tracker của GNOME lưu hash cho các file:

```text
<file:///home/centos/Desktop/staged_encryption_token.conf> extractorHash "d35fd368fe97892c95134d493a67d39834817454eec787cddc36b8e1ca5612c3"
<file:///home/centos/Desktop/admin_infrastructure_tokens.conf> extractorHash "d35fd368fe97892c95134d493a67d39834817454eec787cddc36b8e1ca5612c3"
<file:///home/centos/Documents/incident_triage_confirmed.txt> extractorHash "d35fd368fe97892c95134d493a67d39834817454eec787cddc36b8e1ca5612c3"
```

Hash d35fd368... xuất hiện cho nhiều file → có thể là hash của tracker extractor, không phải SHA256 của malware.

### 5.5. Screenshot
Tên file: /tmp/.frame_3625_1788885211.png (file ẩn, có dấu chấm đầu).

Từ memory, tìm thấy 2 PNG 1920×1080:

```text
frame_3625_1baf2de0f.png (1.6 MB)
frame_3625_1cf4f8b7a.png (1.8 MB)
```

Tuy nhiên dump bị corrupt do đọc sai chunk length (lỗi ở chunk tRNS). Cần parse PNG chunk structure đúng cách.

### 5.6. Email
Chuỗi xuất hiện trong memory:

```text
11+02GianviCi@gmx.it
```

Phần 11+02 có khả năng là nhiễu hoặc tiền tố phiên bản. GianviCi@gmx.it là ứng viên; 11+02 cũng có thể thuộc local-part hợp lệ, nên chưa thể loại bỏ.

Các email khác như alexander.pohoyda@gmx.net, elak-47@gmx.ne, v.merkatz@gmx.net, wepmaschda@gmx.de không liên quan đến ngữ cảnh malware.

### 5.7. SHA256 malware
Đã thử dump ELF từ memory tại nhiều offset:

kworker_daemon: SHA256 ed36d17a8c5c15f09919cc912cf3c00a49d332d20d1a9af4239e1b59958ac2a5

sys_audit_collector: nhiều hash khác nhau do dump sai kích thước (b0e2b601..., 9e0b83ff..., ff57dc53...)

Hướng thử tiếp (chưa xác minh): dùng ELF section header để ước lượng phạm vi file. Cách này không đảm bảo khôi phục đúng file gốc từ RAM:

```python
import mmap, hashlib, struct

with open("mem.dmp", "rb") as f:
    mem = mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ)

needle = b"sys_audit_collector"
idx = 0
while True:
    idx = mem.find(needle, idx)
    if idx == -1: break
    start = max(0, idx - 500*1024)
    region = mem[start:idx]
    elf_pos = region.rfind(b'\x7fELF')
    if elf_pos != -1:
        off = start + elf_pos
        e_shoff = struct.unpack('<Q', mem[off+0x28:off+0x30])[0]
        e_shentsize = struct.unpack('<H', mem[off+0x3a:off+0x3c])[0]
        e_shnum = struct.unpack('<H', mem[off+0x3c:off+0x3e])[0]
        if e_shoff and e_shnum:
            size = e_shoff + e_shnum * e_shentsize
            data = mem[off:off+size]
            print(f"ELF @ 0x{off:x}, size={size}, SHA256={hashlib.sha256(data).hexdigest()}")
    idx += 1
```

## 6. Tổng hợp câu trả lời
| Câu | Nội dung | Ứng viên / Trạng thái |
| --- | --- | --- |
| 1 | Email tài khoản chứa malware | GianviCi@gmx.it (cần xác nhận, có thể có tiền tố 11+02) |
| 2 | SHA256 malware collector | Chưa xác định; sys_audit_collector cần dump đúng kích thước ELF. kworker_daemon có hash ed36d17a... nhưng không phải collector |
| 3 | Password archive | Winter2026!CorporateAccess# (từ incident note, có thể là decoy) |
| 4 | MD5 trong screenshot | Chưa có; cần dump lại PNG /tmp/.frame_3625_1788885211.png đúng cách và OCR |
## 7. Hướng hoàn thiện
Dump lại screenshot: parse PNG chunk structure, đọc length từng chunk, dump đến IEND. Sau đó OCR bằng tesseract để đọc MD5 hash.

Khôi phục ELF sys_audit_collector từ page cache nếu có thể, kiểm tra tính toàn vẹn rồi tính SHA256.

Xác nhận password: tìm lệnh zip -P hoặc 7z -p trong memory/bash history.

Xác nhận email: kiểm tra ngữ cảnh xung quanh GianviCi@gmx.it để loại bỏ tiền tố nhiễu.

Sau khi có đủ 4 đáp án, ghép flag:

```text
cscv2026{answer1_answer2_answer3_answer4}
```

## 8. Tóm tắt manh mối
| Manh mối | Giá trị |
| --- | --- |
| Kernel | 5.14.0-22.el9.x86_64 (CentOS Stream 9) |
| User | centos |
| Hostname | centosstream9 |
| Malware | kworker_daemon, sys_audit_collector (PyInstaller ELF) |
| Archive | /tmp/documents_staging.zip (39 files) |
| Exfil | Mega.nz, folder CL5xEIRR |
| Screenshot | /tmp/.frame_3625_1788885211.png |
| Email ứng viên | GianviCi@gmx.it |
| Password ứng viên | Winter2026!CorporateAccess# |
| Decoy flag | FLAG{th1s_1s_th3_r34l_fl4g_c0nf1rm3d_by_ch4ll_m4k3r} |

> Write-up ghi lại tiến độ từ ghi chú điều tra; chưa kiểm chứng lại trên memory dump hoặc PCAP gốc. Flag chưa hoàn thiện.
