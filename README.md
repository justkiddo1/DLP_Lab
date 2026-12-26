# DLP_Lab

Công cụ dòng lệnh quét file để tìm **dữ liệu cá nhân và secret bị lộ**, che giá trị nhạy cảm và xuất kết quả theo chuẩn ECS để giám sát trên Elastic.

```
File → dlp-scan → JSONL (ECS) → Filebeat → Elasticsearch → Kibana
```

![Dashboard](docs/img/dashboard.png)

## Tính năng

- Kiểm tra hợp lệ (Luhn, đầu số, mã tỉnh) và từ khóa ngữ cảnh để tính điểm tin cậy
- Che giá trị khi xuất báo cáo (mặc định `partial`)
- Fingerprint bằng HMAC để đối chiếu cùng một giá trị giữa nhiều file
- Baseline để chỉ báo phát hiện mới
- Exit code rõ ràng, dùng được trong tác vụ định kỳ

## Phát hiện được gì

| Rule | Nội dung | Severity |
|---|---|---|
| `private_key` | Header của private key | 95 |
| `credit_card` | Số thẻ tín dụng | 90 |
| `aws_access_key` | AWS access key ID | 90 |
| `github_token` | GitHub token | 90 |
| `us_ssn` | Số SSN (Mỹ) | 80 |
| `vn_cccd` | Căn cước công dân | 80 |
| `jwt` | JSON Web Token | 70 |
| `generic_secret` | Mật khẩu / API key viết cứng | 60 |
| `vn_phone` | Số di động Việt Nam | 40 |
| `email` | Địa chỉ email | 30 |

## Cài đặt

Cần Python 3.10 trở lên. Phần quét chỉ dùng thư viện chuẩn.

```powershell
git clone https://github.com/justkiddo1/DLP_Lab.git
cd DLP_Lab
$env:PYTHONPATH = "src"
$env:DLP_FINGERPRINT_KEY = "thay-bang-chuoi-bi-mat"
```

## Sử dụng

```powershell
python -m dlp file <đường_dẫn>
python -m dlp file <đường_dẫn> -f jsonl -o out.jsonl
python -m dlp file <đường_dẫn> --min-severity 80
python -m dlp file <đường_dẫn> --write-baseline baseline.json
python -m dlp file <đường_dẫn> --baseline baseline.json
```

| Exit code | Ý nghĩa |
|---|---|
| 0 | Không có phát hiện |
| 1 | Có phát hiện |
| 2 | Sai tham số hoặc đường dẫn |
| 3 | Lỗi khi quét, kết quả không đầy đủ |

Chi tiết: [CLI](docs/cli.md), [schema JSONL](docs/jsonl-schema.md).

## Demo với Elastic

Cần Docker Desktop và khoảng 3 GB RAM trống. Cấu hình này tắt xác thực, **chỉ dùng để demo trên máy cá nhân**.

```powershell
python tools\gen_data.py --rows 5000 --log-lines 10000 --out data\bench_small
python -m dlp file data\bench_small -f jsonl -o deploy\data\out.jsonl
cd deploy
docker compose up -d
```

Mở http://localhost:5601. Xem thêm [hướng dẫn demo](docs/elastic-demo.md).

## Xử lý cảnh báo

| Loại | Xác minh | Xử lý |
|---|---|---|
| Secret (AWS, GitHub, private key, JWT, mật khẩu) | Giá trị thật hay mẫu? Còn hiệu lực không? Ai truy cập được file? | Thu hồi và đổi khóa, kiểm tra log truy cập (ví dụ AWS CloudTrail), xóa khỏi file và lịch sử git |
| Thẻ, CCCD, SSN | Dữ liệu thật hay dữ liệu test? File có được phép chứa không? | Hạn chế quyền truy cập, chuyển hoặc xóa file, báo người phụ trách dữ liệu |
| Email, số điện thoại | Số lượng bao nhiêu, file nằm ở đâu? | Ưu tiên khi có nhiều bản ghi hoặc file được chia sẻ rộng |

Phát hiện báo nhầm thì đưa vào baseline và ghi lý do vào trường `reason`.

## Kiểm thử

```powershell
pip install pytest
python -m pytest -q
python tools\eval_bench.py data\bench_small
```

## Hạn chế

- Chỉ đọc file dạng text, chưa đọc PDF, DOCX, XLSX hay file nén.
- Quét theo từng dòng, nên không bắt được dữ liệu trải trên nhiều dòng.
- Khi quét thư mục, file lớn hơn 10 MB bị bỏ qua.
- `generic_secret` có thể báo nhầm và bỏ sót mật khẩu chỉ toàn chữ hoặc số.
- Benchmark chạy trên dữ liệu giả, không phản ánh độ chính xác ngoài thực tế, và chưa đo các rule secret.