# SentinelNG Multi-SDK Testing Guide

This guide provides step-by-step instructions to verify all 9 SentinelNG SDKs.

## 1. Mock Backend Setup
Ensure the SentinelNG stack is running (including Nginx Gateway):
```bash
cd /home/psalmprax/sentinel
docker-compose up -d
```
All SDKs should target the Gateway at `http://localhost:8010`.

## 2. Testing Python SDK
```bash
cd /home/psalmprax/sentinel/examples
python3 python_sdk_demo.py
```
**Expected**: Output showing `risk_score` and `PASS`.

## 3. Testing Go SDK
```bash
cd /home/psalmprax/sentinel/examples
go run go_sdk_demo.go
```
**Expected**: Risk evaluation printed to console.

## 4. Testing Java SDK
```bash
cd /home/psalmprax/sentinel/examples
java JavaSDKDemo.java # Requires SDK jars in classpath
```

## 5. Testing Node.js SDK
```bash
cd /home/psalmprax/sentinel/examples
node js_sdk_demo.js
```

## 6. Testing Rust SDK
```bash
cd /home/psalmprax/sentinel/examples
# Note: Requires cargo run in sdk/rust
```

## 7. Testing .NET SDK
```bash
# Requires .NET 6.0 SDK
dotnet run /home/psalmprax/sentinel/examples/dotnet_sdk_demo.cs
```

## 8. Testing PHP SDK
```bash
php /home/psalmprax/sentinel/examples/php_sdk_demo.php
```

## 9. Testing C++ SDK
```bash
g++ /home/psalmprax/sentinel/sdk/cpp/sentinel.cpp -lcurl -o sentinel_cpp
./sentinel_cpp
```

## 10. Testing Flutter (Dart) SDK
```bash
dart /home/psalmprax/sentinel/examples/flutter_sdk_demo.dart
```

---
*Verification Checklist:*
- [ ] API Key correctly transmitted in `X-Sentinel-Key` header.
- [ ] JSON response correctly parsed into native types/structs.
- [ ] Error codes (403, 500) handled gracefully.
