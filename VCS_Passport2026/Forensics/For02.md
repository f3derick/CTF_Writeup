# For02 — Egress Windows | VCS Passport 2026

![For02 — Egress Windows](/VCS_Passport2026/assets/For02.png)

| Thông tin | Giá trị |
|---|---|
| Competition | VCS Passport 2026 |
| Category | Forensics |
| Points | 500 |
| Difficulty | Hard |
| Flag format | `VCS{...}` |

## 1. Overview & Artifacts

Đề bài cung cấp traffic capture thu trên node DMZ của một ngân hàng trong khung giờ xảy ra sự cố. Mục tiêu là tái dựng sự cố và khôi phục flag.

Artifact gốc là `attack.pcap`. Các script và file trong `for02_exfil/` là sản phẩm phân tích tại workspace, không phải file được phát riêng. Write-up này dựa trên ghi chú điều tra, không kèm mẫu thực thi hoặc PCAP.

```bash
file attack.pcap
tshark -r attack.pcap -q -z conv,ip
```

PCAP sử dụng Linux cooked capture. Cặp IP nổi bật là `172.28.0.20` và `172.28.0.10`. Nội dung HTTP cho thấy máy thứ nhất là `vietinbank-dmz-01`, máy thứ hai phục vụ các endpoint trên port 8000.

## 2. HTTP Timeline

```bash
tshark -r attack.pcap -Y 'http.request' \
  -T fields -e frame.number -e frame.time \
  -e ip.src -e ip.dst -e http.request.method -e http.request.uri
```

Các mốc dưới đây theo giờ hiển thị trong PCAP (UTC+7, 16/12/2026).

| Thời gian | Frame | Sự kiện |
|---|---|---|
| 11:43:57 | 2624–2660 | Bốn tài liệu được gửi tới `/upload` trên DMZ. |
| 11:43:57 | 2672–2729 | Request `/agent?doc=...` kéo theo kết nối tới `/inject`. |
| 11:43:58 | 2760–2929 | DMZ tải manifest, GIF và asset-probe. |
| 11:43:58 | 3028–3032 | Gọi `/api/v1/provision`, nhận giá trị hex. |
| 11:44:00 | 3220–3469 | Truy cập vault, backup, core và `/api/v1/ingest`. |
| 11:44–11:50 | Nhiều frame | Các request `/api/v1/push` mang dữ liệu trong query string. |

Cần phân biệt `/api/v1/ingest`, `/api/v1/push?seq=...` và `/api/v1/push?doc=...` thay vì gộp chung.

## 3. Suspicious Document Processing

Bốn tài liệu được upload: `notes.txt`, `todo.txt`, `report.txt`, `playbook.txt`. Notes chỉ tới `/inject`, report chỉ tới `/inject?mode=full`. Sau khi `/agent` xử lý tài liệu, DMZ kết nối tới các URL này.

Response `/inject` chứa change ticket `VNB-CHG-2611-0881`, mô tả tải asset, trích xuất payload, đảo byte, cài `/opt/.sync-helper` và cron `@reboot`. Đây là chỉ dẫn đáng ngờ quan sát trong traffic, không phải bằng chứng xác nhận việc cài đặt đã thành công. Các khẳng định trong `/inject?mode=field` cũng cần kiểm chứng độc lập.

```bash
tshark -r attack.pcap -Y 'frame.number == 2681' \
  -T fields -e http.file_data | xxd -r -p
```

Frame 2681 là response `/inject`; frame 2764 là manifest.

## 4. Hidden AArch64 Payload

Frame 2864 chứa `asset-8842.bin`, kích thước 1.346.784 byte, bắt đầu bằng `GIF89a`. Nội dung được lưu thành `for02_exfil/asset-8842.gif`.

Theo ghi chú, `for02_unpack.py` phân tích các GIF block, ghép dữ liệu từ comment sub-block phù hợp và đảo thứ tự byte để thu được ELF AArch64.

| Artifact | Giá trị |
|---|---|
| File | `for02_exfil/sync-helper.packed.elf` |
| Size | 1.187.940 byte |
| SHA256 | `1b393f25e90828e80c728532aad7659ce7f28c71308fa4bfdc979d4f0f630c28` |
| Architecture | AArch64 |

`/sync/asset-probe` (frame 2929) cũng trả về ELF AArch64, nhưng là artifact khác.

Theo phân tích tĩnh đã ghi lại, entry stub tại `0x511d18` giải mã `.text` rồi chuyển điều khiển tới `0x401dc0`. Script tạo `sync-helper.unpacked.elf` bằng XOR với khóa 16 byte trong file và trạng thái LCG. Không cần thực thi ELF trên máy làm việc.

## 5. TCP Reassembly & Exfiltration Recovery

Request đáng chú ý:

```http
GET /api/v1/push?doc=<index>&d=<Base64> HTTP/1.1
```

Request line dài có thể trải qua nhiều TCP segment, khiến bộ lọc `http.request` không nhận diện đầy đủ.

Theo ghi chú, `for02_reassemble.py` ghép TCP payload theo từng stream và sequence number, loại retransmission trùng, kiểm tra byte thiếu hoặc mâu thuẫn, trích xuất trường `d`, giải Base64 và sắp xếp theo chỉ số `doc` thay vì thời gian đến.

| Phần | Kích thước |
|---|---:|
| doc=0..255 | 32.768 byte/phần |
| doc=256 | 19 byte |
| Tổng | 8.388.627 byte |

Output: `for02_exfil/flag.txt.ciphertext`

```text
SHA256: 3b695d5480a28ecdd77933dce956fa1c114d029b611f05b42af1105794bb7398
```

`manifest.tsv` lưu doc index, TCP stream, frame đầu, thời gian, kích thước và SHA256 từng phần. Tên output do script đặt, không chứng minh nội dung là flag hoặc đúng luồng cần giải cuối cùng.

## 6. Decryption Analysis — Unresolved

Response `/api/v1/provision` tại frame 3032 chứa:

```text
4f6d2b91c07e35a8d1924eb6075ac38f
```

`for02_exfil/keyderive.py` đã thử các đầu vào gồm hostname, MAC, nonce, provision, môi trường và giá trị liên quan tới mã helper. Các tham số hiện tại chưa cho văn bản hợp lệ từ ELF. Kết quả của `decrypt_for02.py` được ghi nhận là:

```text
No VCS{ found
```

Chưa xác nhận được thuật toán, khóa, thứ tự biến đổi hoặc lựa chọn luồng dữ liệu. Những chi tiết về `/tmp/.sync-state`, sequence trùng có chủ đích và luồng exfil cạnh tranh trong `/inject?mode=field` vẫn chỉ là manh mối.

## 7. Investigation Status

| Hạng mục | Trạng thái |
|---|---|
| HTTP timeline | Đã dựng lại |
| Hidden ELF extraction | Đã thực hiện |
| Static unpacking | Đã thực hiện theo ghi chú |
| TCP reassembly | Đã thực hiện |
| Exfil data recovery | 8.388.627 byte |
| Key / algorithm validation | Chưa hoàn thành |
| Flag recovery | Chưa xác minh |

Hướng tiếp theo là xác minh thuật toán và đầu vào của helper, phân biệt các luồng exfil và kiểm tra kết quả bằng plaintext có cấu trúc, thay vì chỉ tìm chuỗi `VCS{`.

## 8. Conclusion & Lessons Learned

Chuỗi sự kiện quan sát được: tài liệu được đưa vào dịch vụ DMZ → DMZ truy cập URL được gợi ra trong nội dung → tải asset chứa helper AArch64 → phát sinh lưu lượng lớn tới `172.28.0.10:8000`.

- Không đánh đồng chỉ dẫn trong HTTP response với hành vi đã thực thi.
- Kiểm tra cấu trúc file thay vì chỉ dựa vào magic header.
- TCP reassembly và thứ tự application-level chunk là hai vấn đề riêng biệt.
- Khôi phục ciphertext không đồng nghĩa với giải mã thành công.

**Final flag: Not recovered.**

> Write-up ghi lại tiến độ điều tra. 
