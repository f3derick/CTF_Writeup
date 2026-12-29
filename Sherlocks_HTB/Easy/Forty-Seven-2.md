# FortySeven-2 

> Static Malware Analysis / DFIR — AsyncShell-v1


## 1. Tổng quan thử thách & Thông tin mẫu (Overview)

|                             |                                                                  |
|-----------------------------|------------------------------------------------------------------|
| **Nền tảng & Chuyên mục**   | Hack The Box – Sherlocks (Malware Analysis / DFIR)               |
| **Mã băm mẫu (SHA-256)**    | 5488dbae6130ffd0a0840a1cce2b5add22967697c23c924150966eaecebea3c4 |
| **Tên tệp gốc biên dịch**   | 04122023.exe                                                     |
| **Định dạng & Kiến trúc**   | PE32 executable (console) Intel 80386, .NET Framework 4.7.2 (C#) |
| **Họ mã độc / Nhóm APT**    | AsyncShell (AsyncShell-v1) – Nhóm APT-K-47 (Mysterious Elephant) |
| **Máy chủ điều khiển (C2)** | 185.243.113.187                                                  |
| **Môi trường & Công cụ**    | Kali Linux (exiftool, strings, monodis)                          |

## 2. Tình báo mối đe dọa & Định danh mẫu (Threat Intelligence)

Thử thách **FortySeven-2** tiếp nối kịch bản điều tra từ **FortySeven-1**, yêu cầu đối chiếu chỉ số IOC của tệp thực thi thu thập được với báo cáo phân tích chiến dịch của nhóm nghiên cứu bảo mật **Knownsec 404** (tiêu đề: "Unveiling the Past and Present of APT-K-47 Weapon: Asyncshell").

- **Tên gọi định danh:** Nhóm Knownsec 404 đặt tên cho dòng cửa hậu (backdoor) này là **AsyncShell** và phân loại cụ thể mẫu hỗ trợ thực thi đồng thời cả hai trình thông dịch cmd và powershell thuộc phiên bản **AsyncShell-v1**.

- **Nhóm tấn công (Threat Actor):** Công cụ thuộc kho vũ khí của **APT-K-47** (còn được theo dõi dưới tên **Mysterious Elephant**), một nhóm APT hoạt động mạnh tại khu vực Nam Á.

- **Kiến trúc hoạt động:** Mã độc được viết bằng C# trên nền tảng .NET Framework 4.7.2, sử dụng mô hình lập trình bất đồng bộ (Async/Await) thông qua các phương thức ConnectAndExecuteAsync, ProcessCommandsAsync và ExecuteCommandAsync để duy trì kết nối Reverse Shell tới C2.

## 3. Phân tích siêu dữ liệu & Thời gian biên dịch (PE Header)

Sử dụng công cụ exiftool trên Kali Linux để đọc trường TimeDateStamp trong cấu trúc PE Header của tệp nhị phân:

```text
$ exiftool 5488dbae6130ffd0a0840a1cce2b5add22967697c23c924150966eaecebea3c4 | grep "Time Stamp"

Time Stamp : 2084:05:12 06:09:17-04:00
```

**Phân tích kỹ thuật & Chuẩn hóa kết quả DFIR**

- **Quy đổi sang múi giờ chuẩn UTC:** Kết quả exiftool trong báo cáo sử dụng múi giờ EDT (-04:00), nên exiftool tự động trừ 4 tiếng so với giờ gốc. Cộng thêm 4 tiếng và chuẩn hóa dấu phân cách ngày theo định dạng YYYY-MM-DD HH:MM:SS thu được kết quả: **2084-05-12 10:09:17**.

- **Giải thích hiện tượng năm 2084 (Deterministic Build):** Một giả thuyết giải thích timestamp bất thường là tính năng **Deterministic Build** nhằm đảm bảo cùng một mã nguồn khi biên dịch lại sẽ luôn cho ra tệp thực thi giống hệt nhau từng byte (cùng mã SHA-256). Thay vì ghi thời gian thực của đồng hồ hệ thống vào ô TimeDateStamp (4 byte), trình biên dịch ghi 4 byte mã băm của mã nguồn, có thể khiến giá trị chuyển đổi rơi vào năm 2084; chưa xác minh cấu hình build của mẫu.

> Lưu ý điều tra thực tế (DFIR Best Practice)
> 
Vì TimeDateStamp trên tệp .NET chứa giá trị hash (hoặc có thể bị hacker sửa giả bằng kỹ thuật timestomping), để xác định thời điểm mã độc thực sự chạy trên máy nạn nhân, nhà phân tích cần đối chiếu chéo: Windows Prefetch (*.pf), nhật ký Sysmon Event ID 1 / Security Event ID 4688, PowerShell Logs (4103/4104), Amcache/Shimcache và bản ghi kết nối TCP SYN tới IP C2 185.243.113.187.


## 4. Phân tích bảng hàm nhập (Imports Analysis)

Để tránh rủi ro vô tình kích hoạt tệp mã độc (vốn được cấu hình quyền asInvoker trong manifest không tự yêu cầu nâng quyền; điều này không chứng minh tiến trình chạy ẩn) hoặc bị Windows Defender cách ly trên máy thật, ta sử dụng công cụ dịch ngược monodis (thuộc bộ Mono trên Linux) để trích xuất bảng tham chiếu lớp (--typeref) và phương thức (--memberref):

```text
$ monodis --typeref 5488dbae6130ffd0a0840a1cce2b5add22967697c23c924150966eaecebea3c4 | grep -i "Process"

27: [System]System.Diagnostics.ProcessStartInfo

31: [System]System.Diagnostics.Process



$ monodis --memberref 5488dbae6130ffd0a0840a1cce2b5add22967697c23c924150966eaecebea3c4 | grep -i "Process"

Resolved: [System]System.Diagnostics.ProcessStartInfo..ctor

Resolved: [System]System.Diagnostics.ProcessStartInfo.set_FileName

Resolved: [System]System.Diagnostics.ProcessStartInfo.set_Arguments

Resolved: [System]System.Diagnostics.ProcessStartInfo.set_RedirectStandardInput

Resolved: [System]System.Diagnostics.ProcessStartInfo.set_RedirectStandardOutput

Resolved: [System]System.Diagnostics.ProcessStartInfo.set_RedirectStandardError

Resolved: [System]System.Diagnostics.ProcessStartInfo.set_UseShellExecute

Resolved: [System]System.Diagnostics.ProcessStartInfo.set_CreateNoWindow

Resolved: [System]System.Diagnostics.Process..ctor

Resolved: [System]System.Diagnostics.Process.set_StartInfo

Resolved: [System]System.Diagnostics.Process.Start
```

**Đánh giá hành vi & So sánh độ dài tên Import**

- **Hai hàm bị PE Studio gắn cờ cảnh báo:** Khi quét bảng hàm nhập của tệp .NET, PE Studio đối chiếu danh sách MemberRef và đánh dấu 2 phương thức đáng ngờ liên quan đến việc khởi tạo tiến trình ngầm là **Start** (5 ký tự) và **set_UseShellExecute** (19 ký tự). Do đó, tên import dài hơn là **set_UseShellExecute**.

- **Vai trò của set_UseShellExecute trong kỹ thuật Reverse Shell:** Trong .NET, thuộc tính UseShellExecute mặc định có giá trị true (khởi chạy tệp thông qua giao diện Windows Shell). Mã độc bắt buộc phải gọi set_UseShellExecute(false) để tạo tiến trình trực tiếp ở mức hệ thống, từ đó mới kích hoạt được RedirectStandardOutput và RedirectStandardError nhằm hứng kết quả thực thi lệnh gửi ngược về máy chủ C2.

## 5. Trích xuất chuỗi & Dịch ngược mã CIL

### 5.1. Trích xuất chuỗi UTF-16LE bằng lệnh strings

Toàn bộ chuỗi văn bản tự định nghĩa (User Strings) bên trong tệp thực thi .NET được lưu trữ ở vùng \#US dưới dạng mã hóa **UTF-16 Little-Endian** (2 byte cho mỗi ký tự). Vì vậy cần sử dụng tham số -el để trích xuất đầy đủ:

```text
$ strings -el 5488dbae6130ffd0a0840a1cce2b5add22967697c23c924150966eaecebea3c4

185.243.113.187

Connected to server.

Error connecting to the server:

Connection lost. Reconnecting...

Attempting to reconnect in {0} seconds...

Exiting the application.

Max reconnection attempts reached. Exiting the application.

exit

Server disconnected.

powershell

Command:

Output:

InternalName: 04122023.exe | OriginalFilename: 04122023.exe
```

### 5.2. Phân tích luồng xử lý lệnh trong mã CIL

Dịch ngược nội dung phương thức ExecuteCommandAsync bằng monodis cho thấy chi tiết cách mã độc phân luồng trình thông dịch khi nhận lệnh từ C2:

```text
$ monodis 5488dbae6130ffd0a0840a1cce2b5add22967697c23c924150966eaecebea3c4 | grep -A 35 "ExecuteCommandAsync"

IL_0018: ldstr "cmd"

IL_001d: callvirt instance void class [System]System.Diagnostics.ProcessStartInfo::set_FileName(string)

IL_0023: ldstr "/c "

...

IL_004e: ldc.i4.0

IL_004f: callvirt instance void class [System]System.Diagnostics.ProcessStartInfo::set_UseShellExecute(bool)

IL_0055: ldc.i4.1

IL_0056: callvirt instance void class [System]System.Diagnostics.ProcessStartInfo::set_CreateNoWindow(bool)

IL_005c: ldloc.1

IL_005d: ldfld string Client/'<>c__DisplayClass10_0'::command

IL_0062: callvirt instance string string::ToLower()

IL_0067: ldstr "powershell"

IL_006c: callvirt instance bool string::StartsWith(string)

IL_0071: brfalse.s IL_007e

IL_0073: ldloc.2

IL_0074: ldstr "powershell"

IL_0079: callvirt instance void class [System]System.Diagnostics.ProcessStartInfo::set_FileName(string)
```

- **Ngắt phiên kết nối gọn gàng (exit):** Trong vòng lặp nhận lệnh (ProcessCommandsAsync), mã độc so sánh chuỗi lệnh nhận được với từ khóa **exit**. Nếu trùng khớp, biến trạng thái isRunning được gán về false để thoát vòng lặp và đóng socket mạng sạch sẽ.

- **Kích hoạt trình thông dịch PowerShell (powershell):** Mặc định mọi lệnh đều được thiết lập chạy qua cmd /c (IL_0018). Tuy nhiên, tại lệnh IL_0062 – IL_0079, mã độc chuyển chuỗi lệnh về chữ thường (ToLower()) và kiểm tra StartsWith("powershell"). Nếu chuỗi lệnh bắt đầu bằng **powershell**, thuộc tính FileName sẽ được ghi đè thành powershell để thực thi bằng PowerShell.

## 6. Bảng tổng hợp đáp án (Challenge Flags)

|        |                                                                                                                            |                         |
|--------|----------------------------------------------------------------------------------------------------------------------------|-------------------------|
| **\#** | **Câu hỏi thử thách (Question)**                                                                                           | **Đáp án (Flag)**       |
| 1      | Thinking back to the blogs we looked at in the first challenge. What does Knownsec 404 call this executable?               | **AsyncShell**          |
| 2      | What is the listed creation time of the executable?                                                                        | **2084-05-12 10:09:17** |
| 3      | PE Studio flags two suspicious imports related to process execution. Which import name is longer?                          | **set_UseShellExecute** |
| 4      | What keyword cleanly terminates the session?                                                                               | **exit**                |
| 5      | The executable normally uses cmd.exe to run commands. What must the command begin with to trigger a different interpreter? | **powershell**          |

