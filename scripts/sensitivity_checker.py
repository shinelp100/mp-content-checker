#!/usr/bin/env python3
"""
公众号内容敏感检测工具
检测文章中的敏感词、违禁词、联系方式等

Usage:
    python sensitivity_checker.py --input "文章内容"
    python sensitivity_checker.py --input article.txt --output report.json
    python sensitivity_checker.py --input "内容" --format markdown
"""

import argparse
import json
import re
import os
import sys
from pathlib import Path
from typing import Dict, List, Tuple, Optional
from dataclasses import dataclass, asdict
from collections import defaultdict

# 获取词库目录
SKILL_DIR = Path(__file__).parent.parent
REFERENCES_DIR = SKILL_DIR / "references"


@dataclass
class DetectionResult:
    """单个检测结果"""
    word: str
    category: str
    severity: str
    position: int
    context: str  # 上下文（前后20字）
    suggestion: str


@dataclass
class ContactResult:
    """联系方式检测结果"""
    type: str
    content: str
    position: int


@dataclass
class CheckReport:
    """完整检测报告"""
    risk_level: str  # critical/high/medium/low
    sensitive_words: List[DetectionResult]
    contacts: List[ContactResult]
    statistics: Dict
    suggestions: List[str]


class WordLibraryLoader:
    """词库加载器"""
    
    def __init__(self):
        self.word_library = {}
        self._load_all_libraries()
    
    def _load_all_libraries(self):
        """加载所有词库"""
        # 敏感词库
        sensitive_file = REFERENCES_DIR / "sensitive_words.json"
        if sensitive_file.exists():
            with open(sensitive_file, encoding="utf-8") as f:
                self.word_library["sensitive"] = json.load(f)
        
        # 广告法违禁词
        ad_file = REFERENCES_DIR / "advertising_law.json"
        if ad_file.exists():
            with open(ad_file, encoding="utf-8") as f:
                self.word_library["advertising"] = json.load(f)
        
        # 诱导分享话术
        induce_file = REFERENCES_DIR / "induce_share.json"
        if induce_file.exists():
            with open(induce_file, encoding="utf-8") as f:
                self.word_library["induce"] = json.load(f)
        
        # 如果词库不存在，使用内置基础词库
        if not self.word_library.get("sensitive"):
            self.word_library["sensitive"] = self._get_builtin_sensitive_words()
        
        if not self.word_library.get("advertising"):
            self.word_library["advertising"] = self._get_builtin_ad_words()
    
    def _get_builtin_sensitive_words(self) -> Dict:
        """内置基础敏感词库"""
        return {
            "political": {
                "keywords": [],
                "severity": "critical",
                "description": "政治敏感词"
            },
            "terrorism": {
                "keywords": [],
                "severity": "critical",
                "description": "暴恐违禁词"
            },
            "pornography": {
                "keywords": [],
                "severity": "high",
                "description": "色情低俗词"
            }
        }
    
    def _get_builtin_ad_words(self) -> Dict:
        """内置广告法违禁词库"""
        return {
            "absolute": {
                "keywords": [
                    "国家级", "世界级", "最高级", "第一", "唯一", "首个",
                    "首选", "顶级", "最新", "最先进", "最大", "最小",
                    "最", "最佳", "最优秀", "最好", "最专业", "最权威",
                    "独家", "独家代理", "独家供应", "独家设计",
                    "填补国内空白", "首家", "首发", "首屈一指",
                    "无", "毫无", "完全没有", "100%", "零风险",
                    "彻底", "永久", "全能", "全效", "根治",
                    "一流", "特级", "顶级", "极佳", "绝佳",
                    "史无前例", "前所未有", "巨大", "极", "甚",
                    "超级", "特级", "绝佳", "极好", "极佳",
                ],
                "severity": "high",
                "description": "绝对化用语（广告法违禁）"
            },
            "false_claim": {
                "keywords": [
                    "疗效", "治愈", "药效", "医疗效果", "治疗",
                    "康复", "痊愈", "诊断", "处方", "药物",
                    "无效退款", "保险公司保险", "安全无副作用",
                    "见效快", "疗效显著", "药到病除",
                ],
                "severity": "high",
                "description": "虚假承诺用语"
            },
            "investment": {
                "keywords": [
                    "保收益", "稳赚", "暴利", "高回报", "零风险",
                    "投资回报", "预期收益", "保证收益", "固定收益",
                    "年化收益", "收益率", "收益保障",
                    "无风险", "低风险", "安全可靠",
                    "快速致富", "轻松赚钱", "躺赚",
                ],
                "severity": "high",
                "description": "投资收益承诺（金融广告违禁）"
            }
        }
    
    def get_all_words(self) -> List[Tuple[str, str, str]]:
        """获取所有词及其分类"""
        words = []
        
        # 敏感词
        for category, data in self.word_library.get("sensitive", {}).items():
            # 跳过注释字段
            if category.startswith("_"):
                continue
            if isinstance(data, dict):
                severity = data.get("severity", "medium")
                for word in data.get("keywords", []):
                    words.append((word, category, severity))
        
        # 广告违禁词
        for category, data in self.word_library.get("advertising", {}).items():
            # 跳过注释字段
            if category.startswith("_"):
                continue
            if isinstance(data, dict):
                severity = data.get("severity", "high")
                for word in data.get("keywords", []):
                    words.append((word, f"ad_{category}", severity))
        
        # 诱导分享
        for category, data in self.word_library.get("induce", {}).items():
            # 跳过注释字段
            if category.startswith("_"):
                continue
            if isinstance(data, dict):
                severity = data.get("severity", "medium")
                for word in data.get("keywords", []):
                    words.append((word, category, severity))
        
        return words


class ContactDetector:
    """联系方式检测器"""
    
    def __init__(self):
        self.patterns = {
            "phone": re.compile(r'1[3-9]\d{9}'),
            "wechat": re.compile(r'(?:微信号|微信|加我|联系我)[：:]\s*[a-zA-Z][\w-]{5,19}|[a-zA-Z][\w-]{5,19}(?:\s*加微信|\s*微信)'),
            "qq": re.compile(r'(?:QQ|qq)[：:]\s*[1-9]\d{4,10}|[1-9]\d{5,10}(?:\s*加QQ|\s*QQ号)'),
            "url": re.compile(r'https?://[^\s<>"{}|\\^`\[\]]+'),
            "qr_code": re.compile(r'(?:扫码|扫描|二维码)[^\n]{0,30}'),
        }
    
    def detect(self, content: str) -> List[ContactResult]:
        """检测联系方式"""
        results = []
        
        for type_name, pattern in self.patterns.items():
            matches = pattern.finditer(content)
            for match in matches:
                results.append(ContactResult(
                    type=type_name,
                    content=match.group(),
                    position=match.start()
                ))
        
        return results


class SensitivityChecker:
    """敏感内容检测器"""
    
    def __init__(self, enable_wechat_api: bool = False):
        self.word_loader = WordLibraryLoader()
        self.contact_detector = ContactDetector()
        self.wechat_client = None
        
        if enable_wechat_api:
            try:
                from wechat_api_client import WeChatAPIClient
                self.wechat_client = WeChatAPIClient()
            except ImportError:
                # 同目录导入
                import sys
                from pathlib import Path
                sys.path.insert(0, str(Path(__file__).parent))
                from wechat_api_client import WeChatAPIClient
                self.wechat_client = WeChatAPIClient()
    
    def check(self, content: str, level: str = "quick") -> CheckReport:
        """执行检测"""
        # 1. 词库检测
        sensitive_results = self._check_words(content)
        
        # 2. 联系方式检测
        contact_results = self.contact_detector.detect(content)
        
        # 3. 微信API检测（可选）
        wechat_result = None
        if self.wechat_client and self.wechat_client.is_enabled():
            wechat_result = self.wechat_client.check_text(content)
            # 如果微信API检测出违规，添加到结果
            if wechat_result.errcode != 0:
                # 微信API version 1 只返回errcode，不返回具体内容
                # 添加一个通用提示
                sensitive_results.append(DetectionResult(
                    word="[微信API检测]",
                    category="wechat_official",
                    severity="high",
                    position=0,
                    context="微信官方API检测到违规内容",
                    suggestion="微信官方API检测到内容可能违规，建议仔细检查或修改"
                ))
        
        # 4. 统计信息
        statistics = self._generate_statistics(sensitive_results, contact_results)
        statistics["wechat_api_used"] = self.wechat_client is not None and self.wechat_client.is_enabled()
        statistics["wechat_api_result"] = {
            "errcode": wechat_result.errcode if wechat_result else None,
            "errmsg": wechat_result.errmsg if wechat_result else None
        }
        
        # 5. 风险等级评估
        risk_level = self._assess_risk_level(sensitive_results, contact_results, wechat_result)
        
        # 6. 生成建议
        suggestions = self._generate_suggestions(sensitive_results, contact_results, risk_level, wechat_result)
        
        return CheckReport(
            risk_level=risk_level,
            sensitive_words=sensitive_results,
            contacts=contact_results,
            statistics=statistics,
            suggestions=suggestions
        )
    
    def _check_words(self, content: str) -> List[DetectionResult]:
        """词库匹配检测"""
        results = []
        all_words = self.word_loader.get_all_words()
        
        for word, category, severity in all_words:
            # 精确匹配
            pos = content.find(word)
            if pos != -1:
                # 获取上下文
                start = max(0, pos - 20)
                end = min(len(content), pos + len(word) + 20)
                context = content[start:end]
                
                suggestion = self._get_suggestion(category, word)
                
                results.append(DetectionResult(
                    word=word,
                    category=category,
                    severity=severity,
                    position=pos,
                    context=context,
                    suggestion=suggestion
                ))
        
        return results
    
    def _get_suggestion(self, category: str, word: str) -> str:
        """获取修改建议"""
        suggestions = {
            "political": f"涉及政治敏感内容，建议删除或替换",
            "terrorism": f"涉及暴恐违禁内容，必须删除",
            "pornography": f"涉及低俗内容，建议修改表达方式",
            "ad_absolute": f"绝对化用语违反广告法，建议改为具体数据或删除",
            "ad_false_claim": f"涉及虚假承诺，建议删除或提供证明材料",
            "ad_investment": f"涉及收益承诺，违反金融广告规定，必须删除",
            "wechat_official": f"微信官方API检测到违规，建议仔细检查",
        }
        return suggestions.get(category, f"建议修改或删除'{word}'")
    
    def _assess_risk_level(self, sensitive_words: List, contacts: List, wechat_result = None) -> str:
        """评估风险等级"""
        # 微信API检测出违规
        if wechat_result and wechat_result.errcode != 0:
            return "critical"
        
        # 有critical级别敏感词
        critical_count = sum(1 for r in sensitive_words if r.severity == "critical")
        if critical_count > 0:
            return "critical"
        
        # 有high级别敏感词超过3个
        high_count = sum(1 for r in sensitive_words if r.severity == "high")
        if high_count >= 3:
            return "high"
        if high_count > 0:
            return "medium"
        
        # 联系方式过多
        if len(contacts) > 5:
            return "medium"
        if len(contacts) > 2:
            return "low"
        
        return "low"
    
    def _generate_statistics(self, sensitive_words: List, contacts: List) -> Dict:
        """生成统计信息"""
        category_count = defaultdict(int)
        severity_count = defaultdict(int)
        
        for result in sensitive_words:
            category_count[result.category] += 1
            severity_count[result.severity] += 1
        
        contact_count = defaultdict(int)
        for result in contacts:
            contact_count[result.type] += 1
        
        return {
            "total_sensitive_words": len(sensitive_words),
            "category_distribution": dict(category_count),
            "severity_distribution": dict(severity_count),
            "total_contacts": len(contacts),
            "contact_distribution": dict(contact_count)
        }
    
    def _generate_suggestions(self, sensitive_words: List, contacts: List, risk_level: str, wechat_result = None) -> List[str]:
        """生成整体建议"""
        suggestions = []
        
        # 微信API检测结果
        if wechat_result and wechat_result.errcode != 0:
            suggestions.append("微信官方API检测到违规内容！这是最权威的检测结果，强烈建议修改")
        
        if risk_level == "critical":
            suggestions.append("文章存在严重违规内容，强烈建议大幅修改后再发布")
        elif risk_level == "high":
            suggestions.append("文章存在多处高风险内容，建议逐一修改后再发布")
        elif risk_level == "medium":
            suggestions.append("文章存在一定风险，建议检查修改敏感内容")
        else:
            suggestions.append("文章风险较低，但仍建议检查联系方式等内容")
        
        # 广告法专项提醒
        ad_count = sum(1 for r in sensitive_words if r.category.startswith("ad_"))
        if ad_count > 0:
            suggestions.append(f"发现{ad_count}处广告法违禁词，可能导致行政处罚，务必修改")
        
        # 联系方式提醒
        if len(contacts) > 3:
            suggestions.append(f"联系方式过多({len(contacts)}处)，可能被判定为营销内容")
        
        # 微信API已启用提示
        if wechat_result and wechat_result.errcode == 0:
            suggestions.append("微信官方API检测通过，内容基本安全")
        
        return suggestions


def format_report(report: CheckReport, format_type: str = "text") -> str:
    """格式化输出报告"""
    if format_type == "json":
        return json.dumps(asdict(report), ensure_ascii=False, indent=2)
    
    if format_type == "markdown":
        lines = [
            "# 公众号内容敏感检测报告",
            "",
            f"**风险等级**: {report.risk_level.upper()}",
            "",
            "## 检测统计",
            "",
            f"- 敏感词数量: {report.statistics['total_sensitive_words']}",
            f"- 联系方式数量: {report.statistics['total_contacts']}",
            "",
        ]
        
        if report.statistics['category_distribution']:
            lines.append("### 敏感词分类")
            lines.append("")
            for cat, count in report.statistics['category_distribution'].items():
                lines.append(f"- {cat}: {count}处")
            lines.append("")
        
        if report.sensitive_words:
            lines.append("## 敏感词详情")
            lines.append("")
            for result in report.sensitive_words:
                lines.append(f"### {result.word}")
                lines.append(f"- 类别: {result.category}")
                lines.append(f"- 风险: {result.severity}")
                lines.append(f"- 位置: 第{result.position}字")
                lines.append(f"- 上下文: ...{result.context}...")
                lines.append(f"- 建议: {result.suggestion}")
                lines.append("")
        
        if report.contacts:
            lines.append("## 联系方式检测")
            lines.append("")
            for result in report.contacts:
                lines.append(f"- {result.type}: `{result.content}` (位置: {result.position})")
            lines.append("")
        
        lines.append("## 整体建议")
        lines.append("")
        for suggestion in report.suggestions:
            lines.append(f"- {suggestion}")
        
        return "\n".join(lines)
    
    # 默认文本格式
    lines = [
        "=" * 50,
        "公众号内容敏感检测报告",
        "=" * 50,
        "",
        f"风险等级: {report.risk_level.upper()}",
        "",
        f"检测统计:",
        f"  - 敏感词: {report.statistics['total_sensitive_words']}处",
        f"  - 联系方式: {report.statistics['total_contacts']}处",
        "",
    ]
    
    if report.sensitive_words:
        lines.append("敏感词详情:")
        for result in report.sensitive_words:
            lines.append(f"  [{result.severity}] {result.word}")
            lines.append(f"      类别: {result.category}")
            lines.append(f"      位置: {result.position}")
            lines.append(f"      建议: {result.suggestion}")
        lines.append("")
    
    if report.contacts:
        lines.append("联系方式检测:")
        for result in report.contacts:
            lines.append(f"  - {result.type}: {result.content}")
        lines.append("")
    
    lines.append("整体建议:")
    for suggestion in report.suggestions:
        lines.append(f"  - {suggestion}")
    
    return "\n".join(lines)


def main():
    parser = argparse.ArgumentParser(description="公众号内容敏感检测")
    parser.add_argument("--input", required=True, help="待检测内容或文件路径")
    parser.add_argument("--output", help="输出报告路径")
    parser.add_argument("--format", default="text", choices=["text", "json", "markdown"], help="输出格式")
    parser.add_argument("--level", default="quick", choices=["quick", "full"], help="检测级别")
    parser.add_argument("--wechat-api", action="store_true", help="启用微信官方API检测")
    
    args = parser.parse_args()
    
    # 获取输入内容
    input_path = Path(args.input)
    if input_path.exists():
        with open(input_path, encoding="utf-8") as f:
            content = f.read()
    else:
        content = args.input
    
    # 执行检测
    checker = SensitivityChecker(enable_wechat_api=args.wechat_api)
    report = checker.check(content, args.level)
    
    # 格式化输出
    output = format_report(report, args.format)
    
    # 输出结果
    if args.output:
        with open(args.output, "w", encoding="utf-8") as f:
            f.write(output)
        print(f"报告已保存至: {args.output}")
    else:
        print(output)


if __name__ == "__main__":
    main()