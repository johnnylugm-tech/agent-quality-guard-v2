#!/usr/bin/env python3
"""
Agent Quality Guard - AI 程式碼品質守門員

功能：
- 安全漏洞掃描
- 敏感資訊偵測
- 程式碼品質分析
- 風險評分
- 修復建議
"""

import os
import re
import json
from typing import Dict, List, Optional
from dataclasses import dataclass
from pathlib import Path


@dataclass
class Issue:
    """發現的問題"""
    line: int
    column: int
    severity: str  # critical, warning, info
    category: str   # security, quality, style
    message: str
    rule: str
    suggestion: Optional[str] = None


@dataclass
class Report:
    """掃描報告"""
    file_path: str
    lines_of_code: int
    issues: List[Issue]
    
    @property
    def critical_count(self) -> int:
        return sum(1 for i in self.issues if i.severity == "critical")
    
    @property
    def warning_count(self) -> int:
        return sum(1 for i in self.issues if i.severity == "warning")
    
    @property
    def info_count(self) -> int:
        return sum(1 for i in self.issues if i.severity == "info")
    
    @property
    def risk_score(self) -> int:
        """計算風險分數 0-100"""
        if self.lines_of_code == 0:
            return 0
        score = 100
        score -= self.critical_count * 15
        score -= self.warning_count * 5
        score -= self.info_count * 1
        return max(0, score)


class SecurityScanner:
    """安全漏洞掃描"""
    
    # OWASP Top 10 + 常見問題
    PATTERNS = {
        # 敏感資訊
        "api_key": {
            "pattern": r"(?i)(api[_-]?key|apikey|secret[_-]?key)\s*[:=]\s*['\"][a-zA-Z0-9_\-]{20,}['\"]",
            "severity": "critical",
            "message": "發現 API Key",
            "suggestion": "使用環境變數而不是硬編碼"
        },
        "password": {
            "pattern": r"(?i)(password|passwd|pwd)\s*[:=]\s*['\"][^'\"]+['\"]",
            "severity": "critical",
            "message": "發現密碼硬編碼",
            "suggestion": "使用環境變數或密碼管理器"
        },
        "token": {
            "pattern": r"(?i)(access[_-]?token|auth[_-]?token|bearer)\s+[a-zA-Z0-9_\-\.]+",
            "severity": "critical",
            "message": "發現認證 Token",
            "suggestion": "使用環境變數"
        },
        "private_key": {
            "pattern": r"-----BEGIN (RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----",
            "severity": "critical",
            "message": "發現私鑰",
            "suggestion": "私鑰不應提交到版本控制"
        },
        "aws_key": {
            "pattern": r"(?i)(AKIA|ABIA|ACCA|ASIA)[A-Z0-9]{16}",
            "severity": "critical",
            "message": "發現 AWS Access Key",
            "suggestion": "使用 IAM Role 或環境變數"
        },
        "github_token": {
            "pattern": r"gh[pousr]_[A-Za-z0-9_]{36,}",
            "severity": "critical",
            "message": "發現 GitHub Token",
            "suggestion": "撤銷此 Token 並重新產生"
        },
        
        # SQL Injection
        "sql_injection": {
            "pattern": r"(?i)(execute|exec|query|cursor\.execute)\s*\(\s*['\"].*\%s.*['\"]",
            "severity": "critical",
            "message": "可能的 SQL Injection 風險",
            "suggestion": "使用參數化查詢"
        },
        
        # Command Injection
        "command_injection": {
            "pattern": r"(?i)(os\.system|os\.popen|subprocess\.call|subprocess\.run)\s*\([^)]*\+",
            "severity": "critical",
            "message": "可能的 Command Injection 風險",
            "suggestion": "避免使用 shell=True 或 user input"
        },
        
        # Path Traversal
        "path_traversal": {
            "pattern": r"(?i)(open|read|write)\s*\([^)]*\+.*request\.",
            "severity": "warning",
            "message": "可能的 Path Traversal 風險",
            "suggestion": "驗證並規範化文件路徑"
        },
        
        #_eval
        "unsafe_eval": {
            "pattern": r"\beval\s*\(",
            "severity": "warning",
            "message": "使用 eval() 可能導致程式碼注入",
            "suggestion": "盡量避免使用 eval"
        },
        
        # Hardcoded IP
        "hardcoded_ip": {
            "pattern": r"\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b",
            "severity": "info",
            "message": "發現硬編碼 IP 位址",
            "suggestion": "使用環境變數或配置檔"
        },
        
        # TODO/FIXME
        "todo": {
            "pattern": r"#\s*(TODO|FIXME|HACK|XXX):?\s*",
            "severity": "info",
            "message": "發現待辦事項",
            "suggestion": "追蹤這些任務確保完成"
        }
    }
    
    def scan(self, content: str) -> List[Issue]:
        """掃描內容"""
        issues = []
        lines = content.split('\n')
        
        for line_num, line in enumerate(lines, 1):
            for rule_name, rule in self.PATTERNS.items():
                matches = re.finditer(rule["pattern"], line)
                for match in matches:
                    issues.append(Issue(
                        line=line_num,
                        column=match.start(),
                        severity=rule["severity"],
                        category="security",
                        message=rule["message"],
                        rule=rule_name,
                        suggestion=rule.get("suggestion")
                    ))
        
        return issues


class QualityAnalyzer:
    """程式碼品質分析"""
    
    PATTERNS = {
        # 效能問題
        "loop_in_loop": {
            "pattern": r"for\s+\w+\s+in\s+.*:\s*\n\s*for\s+\w+\s+in\s+",
            "severity": "warning",
            "message": "巢狀迴圈可能影響效能"
        },
        "empty_except": {
            "pattern": r"except\s*.*:\s*\n\s*pass\s*\n",
            "severity": "warning",
            "message": "空的 except 可能隱藏錯誤"
        },
        "broad_exception": {
            "pattern": r"except\s*:",
            "severity": "info",
            "message": "建議捕獲 конкрет例外"
        },
        # 設計問題
        "long_function": {
            "pattern": r"def\s+\w+\([^)]*\):(.*\n){50,}",
            "severity": "warning",
            "message": "函數過長，建議拆分"
        },
        "too_many_args": {
            "pattern": r"def\s+\w+\(([^)]{100,})\)",
            "severity": "warning",
            "message": "參數過多，建議使用 dataclass 或 dict"
        },
        # 安全問題
        "hardcoded_url": {
            "pattern": r"['\"]https?://[^\"']+['\"]",
            "severity": "info",
            "message": "發現 URL 硬編碼",
            "suggestion": "考慮使用環境變數"
        },
        # 最佳實踐
        "print_debug": {
            "pattern": r"\bprint\s*\(",
            "severity": "info",
            "message": "使用 print 除錯",
            "suggestion": "使用 logging 模組"
        },
        "global_variable": {
            "pattern": r"^([A-Z_][A-Z0-9_]*)\s*=\s*[^=]",
            "severity": "info",
            "message": "發現全大寫變數（常數建議）"
        }
    }
    
    def scan(self, content: str) -> List[Issue]:
        """掃描內容"""
        issues = []
        lines = content.split('\n')
        
        # 計算函數長度
        in_function = False
        function_start = 0
        function_lines = []
        
        for line_num, line in enumerate(lines, 1):
            # 檢查函數定義
            func_match = re.match(r'\s*def\s+(\w+)', line)
            if func_match:
                if in_function and len(function_lines) > 50:
                    issues.append(Issue(
                        line=function_start,
                        column=0,
                        severity="warning",
                        category="quality",
                        message=f"函數 {func_match.group(1)} 過長 ({len(function_lines)} 行)",
                        rule="long_function",
                        suggestion="建議拆分為多個小函數"
                    ))
                in_function = True
                function_start = line_num
                function_lines = []
            elif in_function:
                function_lines.append(line)
                if line.strip() and not line.strip().startswith('#'):
                    # 檢查其他規則
                    for rule_name, rule in self.PATTERNS.items():
                        if rule_name != "long_function":
                            if re.search(rule["pattern"], line):
                                issues.append(Issue(
                                    line=line_num,
                                    column=0,
                                    severity=rule["severity"],
                                    category="quality",
                                    message=rule["message"],
                                    rule=rule_name,
                                    suggestion=rule.get("suggestion")
                                ))
        
        return issues


class AgentQualityGuard:
    """Agent Quality Guard 主類"""
    
    def __init__(self):
        self.security_scanner = SecurityScanner()
        self.quality_analyzer = QualityAnalyzer()
    
    def scan_file(self, file_path: str) -> Report:
        """掃描單一檔案"""
        path = Path(file_path)
        
        if not path.exists():
            raise FileNotFoundError(f"檔案不存在: {file_path}")
        
        content = path.read_text(encoding='utf-8')
        
        # 安全掃描
        security_issues = self.security_scanner.scan(content)
        
        # 品質分析
        quality_issues = self.quality_analyzer.scan(content)
        
        # 合併問題
        all_issues = security_issues + quality_issues
        all_issues.sort(key=lambda x: (
            {"critical": 0, "warning": 1, "info": 2}[x.severity],
            x.line
        ))
        
        # 計算行數
        loc = len([l for l in content.split('\n') if l.strip() and not l.strip().startswith('#')])
        
        return Report(
            file_path=str(file_path),
            lines_of_code=loc,
            issues=all_issues
        )
    
    def scan_directory(self, directory: str, extensions: List[str] = None) -> List[Report]:
        """掃描目錄"""
        extensions = extensions or ['.py', '.js', '.ts', '.go', '.java']
        reports = []
        
        for ext in extensions:
            for file_path in Path(directory).rglob(f'*{ext}'):
                # 忽略特定目錄
                if any(skip in str(file_path) for skip in ['node_modules', '.git', '__pycache__', 'venv', '.venv']):
                    continue
                
                try:
                    report = self.scan_file(str(file_path))
                    if report.issues:
                        reports.append(report)
                except Exception as e:
                    print(f"警告：掃描 {file_path} 失敗: {e}")
        
        return reports
    
    def generate_report(self, reports: List[Report]) -> str:
        """生成報告"""
        total_critical = sum(r.critical_count for r in reports)
        total_warning = sum(r.warning_count for r in reports)
        total_info = sum(r.info_count for r in reports)
        
        # 計算平均風險分數
        avg_score = sum(r.risk_score for r in reports) / len(reports) if reports else 100
        
        # 確定等級
        if avg_score >= 90:
            level = "🟢 Healthy"
        elif avg_score >= 70:
            level = "🟡 Warning"
        else:
            level = "🔴 Critical"
        
        lines = [
            "="*50,
            "🔍 Agent Quality Guard 掃描報告",
            "="*50,
            "",
            f"📊 總覽",
            f"  - 檔案數: {len(reports)}",
            f"  - 嚴重問題: {total_critical}",
            f"  - 警告: {total_warning}",
            f"  - 提示: {total_info}",
            f"",
            f"🛡️ 風險評分: {avg_score:.0f} {level}",
            ""
        ]
        
        for report in reports:
            if report.issues:
                lines.append(f"\n📄 {report.file_path}")
                lines.append(f"   LOC: {report.lines_of_code} | 風險: {report.risk_score}")
                
                for issue in report.issues[:5]:  # 每檔最多顯示5個
                    emoji = {"critical": "🔴", "warning": "⚠️", "info": "ℹ️"}[issue.severity]
                    lines.append(f"   {emoji} L{issue.line}: {issue.message}")
                
                if len(report.issues) > 5:
                    lines.append(f"   ... 還有 {len(report.issues) - 5} 個問題")
        
        lines.append("\n" + "="*50)
        
        # 修復建議
        lines.append("\n💡 修復建議:")
        
        if total_critical > 0:
            lines.append("  1. 優先處理嚴重問題 (🔴)")
        if total_warning > 0:
            lines.append(" 2. 檢視警告 (⚠️)")
        if total_info > 0:
            lines.append(" 3. 考慮改善提示 (ℹ️)")
        
        lines.append("\n" + "="*50)
        
        return "\n".join(lines)


# ============ CLI ============

if __name__ == "__main__":
    import sys
    
    guard = AgentQualityGuard()
    
    if len(sys.argv) < 2:
        print("""
🔍 Agent Quality Guard - AI 程式碼品質守門員

使用方法:
    python agent_quality_guard.py <檔案或目錄>

範例:
    python agent_quality_guard.py app.py
    python agent_quality_guard.py ./src
        """)
        sys.exit(1)
    
    target = sys.argv[1]
    
    if os.path.isfile(target):
        report = guard.scan_file(target)
        reports = [report]
    elif os.path.isdir(target):
        reports = guard.scan_directory(target)
    else:
        print(f"錯誤：{target} 不是有效的檔案或目錄")
        sys.exit(1)
    
    # 輸出報告
    print(guard.generate_report(reports))
