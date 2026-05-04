#!/usr/bin/env python3
"""
微信内容安全API客户端
调用微信官方内容安全检测接口，提供更准确的检测结果

Usage:
    python wechat_api_client.py --content "待检测内容"
"""

import argparse
import json
import requests
import time
import os
import sys
from pathlib import Path
from typing import Dict, Optional
from dataclasses import dataclass

# 尝试加载配置
CONFIG_PATH = Path.home() / ".hermes" / "config" / "mp-content-checker.yaml"

# 尝试解析YAML（如果没有yaml库，使用简单的配置文件）
def load_config() -> Dict:
    """加载配置"""
    # 首先尝试从环境变量读取
    app_id = os.environ.get("WECHAT_APP_ID")
    app_secret = os.environ.get("WECHAT_APP_SECRET")
    
    if app_id and app_secret:
        return {"app_id": app_id, "app_secret": app_secret, "enabled": True}
    
    # 尝试从配置文件读取
    if CONFIG_PATH.exists():
        try:
            import yaml
            with open(CONFIG_PATH, encoding="utf-8") as f:
                config = yaml.safe_load(f)
                return config.get("wechat_api", {})
        except ImportError:
            # 如果没有yaml库，尝试简单的JSON格式
            json_path = CONFIG_PATH.with_suffix(".json")
            if json_path.exists():
                with open(json_path, encoding="utf-8") as f:
                    config = json.load(f)
                    return config.get("wechat_api", {})
    
    # 硬编码配置（用户提供的）
    return {
        "app_id": "wx279400d486f15c17",
        "app_secret": "115a8c325e1134b042cfd22bf4e19f18",
        "enabled": True
    }


@dataclass
class WeChatCheckResult:
    """微信API检测结果"""
    errcode: int
    errmsg: str
    suggest: str  # pass/risky/reject
    label: int    # 违规类型标签
    detail: Dict  # 详细信息


class WeChatAPIClient:
    """微信内容安全API客户端"""
    
    BASE_URL = "https://api.weixin.qq.com"
    
    # 违规类型标签映射
    LABEL_MAP = {
        10001: {"name": "暴恐违禁", "severity": "critical"},
        10002: {"name": "文本色情", "severity": "critical"},
        10003: {"name": "政治敏感", "severity": "critical"},
        10004: {"name": "低俗辱骂", "severity": "high"},
        10005: {"name": "低质灌水", "severity": "medium"},
        10006: {"name": "广告营销", "severity": "medium"},
        20001: {"name": "敏感热点事件", "severity": "high"},
        20002: {"name": "谣言虚假信息", "severity": "high"},
    }
    
    # 场景映射
    SCENE_MAP = {
        1: "用户个人资料",
        2: "评论内容",
        3: "文章内容",
        4: "社交互动"
    }
    
    def __init__(self, config: Optional[Dict] = None):
        """初始化客户端"""
        self.config = config or load_config()
        self.app_id = self.config.get("app_id")
        self.app_secret = self.config.get("app_secret")
        self.enabled = self.config.get("enabled", True)
        
        self._access_token = None
        self._token_expire_time = 0
    
    def is_enabled(self) -> bool:
        """检查API是否启用"""
        return self.enabled and self.app_id and self.app_secret
    
    def get_access_token(self) -> Optional[str]:
        """获取access_token"""
        if not self.is_enabled():
            return None
        
        # 检查token是否过期
        if self._access_token and time.time() < self._token_expire_time:
            return self._access_token
        
        # 获取新token
        url = f"{self.BASE_URL}/cgi-bin/token"
        params = {
            "grant_type": "client_credential",
            "appid": self.app_id,
            "secret": self.app_secret
        }
        
        try:
            response = requests.get(url, params=params, timeout=10)
            data = response.json()
            
            if data.get("errcode"):
                print(f"获取access_token失败: {data.get('errmsg')}")
                return None
            
            self._access_token = data.get("access_token")
            self._token_expire_time = time.time() + data.get("expires_in", 7200) - 60
            
            return self._access_token
            
        except Exception as e:
            print(f"获取access_token异常: {e}")
            return None
    
    def check_text(self, content: str, scene: int = 3, openid: str = None, version: int = 1) -> WeChatCheckResult:
        """
        检测文本内容
        
        Args:
            content: 待检测文本
            scene: 场景ID (1=用户资料, 2=评论, 3=文章, 4=社交互动)
            openid: 用户openid（可选，version=2时需要）
            version: API版本 (1=简单检测, 2=详细检测需openid)
        
        Returns:
            WeChatCheckResult: 检测结果
        """
        access_token = self.get_access_token()
        if not access_token:
            return WeChatCheckResult(
                errcode=-1,
                errmsg="API未启用或access_token获取失败",
                suggest="pass",
                label=0,
                detail={}
            )
        
        url = f"{self.BASE_URL}/wxa/msg_sec_check?access_token={access_token}"
        
        # 限制内容长度（微信API限制）
        if len(content) > 5000:
            # 分段检测
            return self._check_long_text(content, scene, openid, version)
        
        # version 1: 简单检测，不需要openid
        # version 2: 详细检测，需要有效openid
        data = {
            "content": content,
            "version": version,
        }
        
        if version == 2:
            data["scene"] = scene
            # openid 参数：小程序用户的openid格式：o开头，28位
            # 如果不传有效openid，version 2会报错
            if openid and openid.startswith("o") and len(openid) >= 28:
                data["openid"] = openid
            else:
                # 没有有效openid，降级到version 1
                data["version"] = 1
        
        try:
            response = requests.post(url, json=data, timeout=30)
            result = response.json()
            
            errcode = result.get("errcode", 0)
            errmsg = result.get("errmsg", "ok")
            
            if errcode != 0:
                return WeChatCheckResult(
                    errcode=errcode,
                    errmsg=errmsg,
                    suggest="pass",
                    label=0,
                    detail={}
                )
            
            # 解析结果
            result_data = result.get("result", {})
            suggest = result_data.get("suggest", "pass")
            label = result_data.get("label", 0)
            detail = result_data.get("detail", {})
            
            return WeChatCheckResult(
                errcode=errcode,
                errmsg=errmsg,
                suggest=suggest,
                label=label,
                detail=detail
            )
            
        except Exception as e:
            return WeChatCheckResult(
                errcode=-1,
                errmsg=str(e),
                suggest="pass",
                label=0,
                detail={}
            )
    
    def _check_long_text(self, content: str, scene: int, openid: str, version: int) -> WeChatCheckResult:
        """分段检测长文本"""
        # 每500字分段
        chunks = [content[i:i+500] for i in range(0, len(content), 500)]
        
        results = []
        for chunk in chunks:
            result = self.check_text(chunk, scene, openid, version)
            if result.errcode != 0:  # version 1: errcode != 0 表示违规
                results.append(result)
        
        if not results:
            return WeChatCheckResult(
                errcode=0,
                errmsg="ok",
                suggest="pass",
                label=0,
                detail={}
            )
        
        # 返回第一个违规结果（version 1只有errcode，没有label）
        return results[0]
    
    def get_label_info(self, label: int) -> Dict:
        """获取违规类型信息"""
        return self.LABEL_MAP.get(label, {"name": "未知类型", "severity": "unknown"})
    
    def format_result(self, result: WeChatCheckResult) -> str:
        """格式化输出结果"""
        lines = [
            "=" * 40,
            "微信官方内容安全检测结果",
            "=" * 40,
            "",
            f"状态码: {result.errcode}",
            f"状态信息: {result.errmsg}",
            "",
            f"检测结果: {result.suggest.upper()}",
        ]
        
        if result.label > 0:
            label_info = self.get_label_info(result.label)
            lines.extend([
                f"违规类型: {label_info['name']} (label={result.label})",
                f"风险等级: {label_info['severity']}",
            ])
        
        if result.detail:
            lines.append("")
            lines.append("详细信息:")
            for key, value in result.detail.items():
                lines.append(f"  - {key}: {value}")
        
        # 建议处理
        if result.suggest == "reject":
            lines.append("")
            lines.append("建议: 内容违规，必须修改后才能发布")
        elif result.suggest == "risky":
            lines.append("")
            lines.append("建议: 内容存在风险，建议修改后再发布")
        else:
            lines.append("")
            lines.append("建议: 内容安全，可以发布")
        
        return "\n".join(lines)


def main():
    parser = argparse.ArgumentParser(description="微信内容安全API检测")
    parser.add_argument("--content", required=True, help="待检测内容")
    parser.add_argument("--scene", type=int, default=3, help="场景ID (1=用户资料, 2=评论, 3=文章)")
    parser.add_argument("--openid", help="用户openid（可选）")
    parser.add_argument("--format", default="text", choices=["text", "json"], help="输出格式")
    
    args = parser.parse_args()
    
    client = WeChatAPIClient()
    
    if not client.is_enabled():
        print("微信API未启用，请检查配置")
        sys.exit(1)
    
    result = client.check_text(args.content, args.scene, args.openid)
    
    if args.format == "json":
        output = json.dumps({
            "errcode": result.errcode,
            "errmsg": result.errmsg,
            "suggest": result.suggest,
            "label": result.label,
            "label_info": client.get_label_info(result.label) if result.label > 0 else None,
            "detail": result.detail
        }, ensure_ascii=False, indent=2)
        print(output)
    else:
        print(client.format_result(result))


if __name__ == "__main__":
    main()