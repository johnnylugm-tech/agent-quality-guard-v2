# 🔒 Agent Quality Guard

> AI 程式碼品質守門員 - 自動偵測 AI 產出程式碼的安全漏洞與品質問題

[![Python Version](https://img.shields.io/badge/python-3.10+-blue)](https://python.org)
[![License: MIT](LICENSE)

---

## ✨ 功能

| 功能 | 說明 |
|------|------|
| 🔐 安全掃描 | OWASP Top 10、敏感資訊偵測 |
| 📊 品質分析 | 程式碼風格、效能問題 |
| 🛡️ 風險評分 | 0-100 分 + 等級 |
| 💡 修復建議 | 具體改善方案 |
| 📁 目錄掃描 | 支援多檔案掃描 |

---

## 🚀 快速開始

```bash
# 安裝
git clone https://github.com/johnnylugm-tech/agent-quality-guard
cd agent-quality-guard

# 掃描單一檔案
python agent_quality_guard.py your_code.py

# 掃描目錄
python agent_quality_guard.py ./src
```

---

## 📊 範例輸出

```
==================================================
🔍 Agent Quality Guard 掃描報告
==================================================

📊 總覽
  - 檔案數: 1
  - 嚴重問題: 3
  - 警告: 1
  - 提示: 3

🛡️ 風險評分: 47 🔴 Critical

📄 test_sample.py
   🔴 L7: 發現 API Key
   🔴 L10: 發現密碼硬編碼
   🔴 L16: 可能的 Command Injection 風險

💡 修復建議:
 1. 優先處理嚴重問題 (🔴)
==================================================
```

---

## 🎯 偵測規則

### 安全問題 (Critical)

| 規則 | 說明 |
|------|------|
| api_key | API Key 硬編碼 |
| password | 密碼硬編碼 |
| token | 認證 Token |
| private_key | 私鑰 |
| sql_injection | SQL Injection |
| command_injection | Command Injection |

### 品質問題 (Warning)

| 規則 | 說明 |
|------|------|
| eval | 不安全的 eval() |
| path_traversal | Path Traversal |
| loop_in_loop | 巢狀迴圈 |
| long_function | 函數過長 |

### 提示 (Info)

| 規則 | 說明 |
|------|------|
| todo | TODO/FIXME |
| print_debug | print 除錯 |
| hardcoded_url | URL 硬編碼 |

---

## 📂 專案結構

```
agent-quality-guard/
├── agent_quality_guard.py  # 主程式
├── test_sample.py          # 測試範例
├── README.md              # 本檔
└── LICENSE                # MIT License
```

---

## 🔧 使用方式

```python
from agent_quality_guard import AgentQualityGuard

guard = AgentQualityGuard()

# 掃描檔案
report = guard.scan_file("app.py")
print(f"風險分數: {report.risk_score}")

# 掃描目錄
reports = guard.scan_directory("./src")
print(guard.generate_report(reports))
```

---

## 📈 風險評分

| 分數 | 等級 | 說明 |
|------|------|------|
| 90-100 | 🟢 Healthy | 安全 |
| 70-89 | 🟡 Warning | 建議改善 |
| 0-69 | 🔴 Critical | 需要立即處理 |

---

## 🤝 貢獻

歡迎提交 Issue 和 Pull Request！

---

## 📄 License

MIT License - 詳見 [LICENSE](LICENSE)

---

Made with 🚀 for AI Builders
