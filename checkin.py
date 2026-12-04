import requests
import os
import re
import sys
import time
import hashlib
import logging
from enum import Enum
from typing import Dict, List, Optional, Tuple, Union
from dataclasses import dataclass, asdict
from pypushdeer import PushDeer
from logging_config import init_logger


class CheckinStatus(Enum):
    """签到状态"""

    SUCCESS = 0
    REPEAT = 1
    FAILURE = -2
    NOT_APPLICABLE = -3  # 客户端判定：域名不适用或同账号已签到，不计入失败
    HUMAN_REQUIRED = -4  # 客户端判定：需要人工完成 Cloudflare 人机验证，不是故障


class ExchangePlan(Enum):
    """兑换计划"""

    PLAN100 = "plan100"
    PLAN200 = "plan200"
    PLAN500 = "plan500"


class APIEndpoint(Enum):
    """API端点"""

    CHECKIN = "/api/user/checkin"
    CHECKIN_CHALLENGE = "/api/user/checkin/challenge"
    STATUS = "/api/user/status"
    POINTS = "/api/user/points"
    EXCHANGE = "/api/user/exchange"


class LogEmoji:
    """日志 Emoji 常量"""

    SUCCESS = "✅"
    FAIL = "❌"
    REPEAT = "🔄"
    PENDING = "⏳"
    CHECKIN = "🎫"
    STATUS = "📊"
    POINTS = "💰"
    EXCHANGE = "🎁"
    START = "🚀"
    END = "🏁"
    COOKIE = "🍪"
    DOMAIN = "🌐"
    WARNING = "⚠️ "
    ERROR = "🔴"
    INFO = "ℹ️ "


def log_method(func):
    """日志装饰器"""

    def wrapper(self, *args, **kwargs):
        method_name = func.__name__
        emoji_map = {
            "checkin": LogEmoji.CHECKIN,
            "get_status": LogEmoji.STATUS,
            "get_points": LogEmoji.POINTS,
            "exchange": LogEmoji.EXCHANGE,
        }
        emoji = emoji_map.get(method_name, LogEmoji.INFO)
        try:
            result = func(self, *args, **kwargs)
            return result
        except Exception as e:
            logger.error(f"{LogEmoji.COOKIE}[{self.cookie_index}] {LogEmoji.DOMAIN}[{self.domain}] {LogEmoji.ERROR} {method_name} 执行失败: {e}")

            DEFAULT_ERRORS = {
                "checkin": {"status": "签到失败", "points": "0", "message": ""},
                "get_status": ("None 天", -2),
                "get_points": ("None 积分", 0),
                "exchange": "",
            }

            if method_name in DEFAULT_ERRORS:
                error_template = DEFAULT_ERRORS[method_name]
                if isinstance(error_template, dict):
                    error_result = error_template.copy()
                    error_result["message"] = f"执行失败: {e}"
                    return error_result
                return error_template
            raise

    return wrapper


class Config:
    """应用配置"""

    ENV_PUSH_KEY = "PUSHDEER_SENDKEY"
    ENV_COOKIES = "GLADOS_COOKIES"
    ENV_EXCHANGE_PLAN = "GLADOS_EXCHANGE_PLAN"
    ENV_VERBOSE = "GLADOS_VERBOSE"
    ENV_DOMAINS = "GLADOS_DOMAINS"
    ENV_USER_AGENT = "GLADOS_USER_AGENT"

    """可选的 Turnstile 打码服务（Turnstile-Solver 兼容接口）"""
    ENV_CAPTCHA_API = "CAPTCHA_API"
    ENV_CAPTCHA_KEY = "CAPTCHA_KEY"
    ENV_CAPTCHA_PROXY = "CAPTCHA_PROXY"
    ENV_CAPTCHA_HTTP_PROXY = "CAPTCHA_HTTP_PROXY"
    ENV_CAPTCHA_TIMEOUT = "CAPTCHA_TIMEOUT"

    """运行模式: checkin = 尝试签到; verify = 只读核对（不签到、不兑换）"""
    ENV_MODE = "GLADOS_MODE"

    """默认兑换计划"""
    DEFAULT_EXCHANGE_PLAN = "plan500"

    """默认是否输出详细响应"""
    DEFAULT_VERBOSE = False

    """默认域名：各站点的 Cookie 不通用，逐站尝试才能判断 Cookie 属于哪一站"""
    DOMAINS = ["glados.cloud", "glados.space", "glados.network", "railgun.info"]

    """Cookie 中必须存在的登录态字段"""
    REQUIRED_COOKIE_FIELDS = ("koa:sess", "koa:sess.sig")

    """兑换计划列表"""
    EXCHANGE_PLANS = {
        ExchangePlan.PLAN100.value: 100,
        ExchangePlan.PLAN200.value: 200,
        ExchangePlan.PLAN500.value: 500,
    }

    """HTTP 头值中不允许出现的控制字符"""
    ILLEGAL_COOKIE_CHARS = re.compile(r"[\x00-\x1f\x7f]")

    """多账号分隔符：换行与 & 等价"""
    COOKIE_SEPARATORS = re.compile(r"[\r\n&]+")

    """粘贴时容易连同请求头名一起复制进来"""
    COOKIE_HEADER_PREFIX = re.compile(r"^\s*cookie\s*:\s*", re.IGNORECASE)

    """去掉折行后可能出现的空字段"""
    DUPLICATE_SEMICOLONS = re.compile(r";\s*;+")

    def __init__(self):
        self.push_key: str = ""
        self.cookies_list: List[str] = []
        self.domains: List[str] = list(self.DOMAINS)
        self.exchange_plan: str = self.DEFAULT_EXCHANGE_PLAN
        self.verbose: bool = self.DEFAULT_VERBOSE
        self.mode: str = "checkin"
        self.user_agent: str = ""
        self.captcha_api: str = ""
        self.captcha_key: str = ""
        self.captcha_proxy: str = ""
        self.captcha_http_proxy: str = ""
        self.captcha_timeout: int = 90
        self._load_config()

    @classmethod
    def _sanitize_cookie(cls, cookie: str) -> str:
        """清理 Cookie：控制字符会让 urllib3 拒绝整个请求头，顺带剥掉常见的粘贴污染"""
        cleaned = cls.ILLEGAL_COOKIE_CHARS.sub("", cookie)
        cleaned = cls.COOKIE_HEADER_PREFIX.sub("", cleaned)
        cleaned = cls.DUPLICATE_SEMICOLONS.sub(";", cleaned)
        return cleaned.strip()

    @classmethod
    def _split_cookies(cls, raw: str) -> List[str]:
        """解析 Cookie：多条 Cookie 用换行 / & 分隔。

        一条 Cookie 头可能因为粘贴被折成多行、每个字段一行，所以不能见到换行就切分：
        只有同一字段名重复出现，才说明这是两条 Cookie 被粘在了一起。
        """
        segments = [segment for segment in (cls._sanitize_cookie(segment) for segment in cls.COOKIE_SEPARATORS.split(raw)) if segment]

        cookies: List[str] = []
        current: List[str] = []
        current_fields: set = set()

        for segment in segments:
            fields = cls._cookie_fields(segment)
            if current and current_fields.intersection(fields):
                cookies.append("; ".join(current))
                current, current_fields = [], set()
            current.append(segment)
            current_fields.update(fields)

        if current:
            cookies.append("; ".join(current))

        # 拼接可能引入空字段（字段原本已带分号），去重避免重复签到
        unique_cookies: List[str] = []
        for cookie in (cls._sanitize_cookie(cookie) for cookie in cookies):
            if cookie and cookie not in unique_cookies:
                unique_cookies.append(cookie)

        if cls.ILLEGAL_COOKIE_CHARS.search(raw):
            logger.warning(f"{LogEmoji.WARNING} '{cls.ENV_COOKIES}' 含换行等控制字符，已按字段还原，共解析出 {len(unique_cookies)} 个 Cookie。")
        return unique_cookies

    @staticmethod
    def _cookie_fields(cookie: str) -> List[str]:
        """Cookie 中出现的字段名（不含值）"""
        return [segment.split("=", 1)[0].strip() for segment in cookie.split(";") if segment.strip()]

    @staticmethod
    def _cookie_fingerprint(cookie: str) -> str:
        """Cookie 指纹：用于核对 Actions 里生效的是否为刚更新的 Secret，不泄露原文"""
        return hashlib.sha256(cookie.encode("utf-8")).hexdigest()[:12]

    @staticmethod
    def _parse_domains(raw: str) -> List[str]:
        """解析域名列表：逗号或空白分隔"""
        return [domain.strip() for domain in re.split(r"[,\s]+", raw) if domain.strip()]

    def _load_config(self) -> None:
        """加载配置"""
        push_key_env: Optional[str] = os.environ.get(self.ENV_PUSH_KEY)
        raw_cookies_env: Optional[str] = os.environ.get(self.ENV_COOKIES)
        exchange_plan_env: Optional[str] = os.environ.get(self.ENV_EXCHANGE_PLAN)
        verbose_env: Optional[str] = os.environ.get(self.ENV_VERBOSE)

        if not push_key_env:
            logger.warning(f"{LogEmoji.WARNING} 环境变量 '{self.ENV_PUSH_KEY}' 未设置。")
            self.push_key = ""
        else:
            self.push_key = push_key_env

        if not raw_cookies_env:
            logger.warning(f"{LogEmoji.WARNING} 环境变量 '{self.ENV_COOKIES}' 未设置。")
            self.cookies_list = []
        else:
            self.cookies_list = self._split_cookies(raw_cookies_env)
            if not self.cookies_list:
                raise ValueError(f"环境变量 '{self.ENV_COOKIES}' 已设置，但未包含任何有效的 Cookie。")

        user_agent_env: Optional[str] = os.environ.get(self.ENV_USER_AGENT)
        if user_agent_env and user_agent_env.strip():
            self.user_agent = user_agent_env.strip()
            logger.info(f"{LogEmoji.SUCCESS} 使用 '{self.ENV_USER_AGENT}' 指定的请求 UA: {self.user_agent}")

        self.captcha_api = (os.environ.get(self.ENV_CAPTCHA_API) or "").strip()
        self.captcha_key = (os.environ.get(self.ENV_CAPTCHA_KEY) or "").strip()
        self.captcha_proxy = (os.environ.get(self.ENV_CAPTCHA_PROXY) or "").strip()
        self.captcha_http_proxy = (os.environ.get(self.ENV_CAPTCHA_HTTP_PROXY) or "").strip()
        mode_env = (os.environ.get(self.ENV_MODE) or "").strip().lower()
        if mode_env in ("checkin", "verify"):
            self.mode = mode_env
        elif mode_env:
            logger.warning(f"{LogEmoji.WARNING} 环境变量 '{self.ENV_MODE}' 的值 '{mode_env}' 无效, 可选 checkin / verify, 使用默认 checkin。")
        if self.mode == "verify":
            logger.info(f"{LogEmoji.INFO} 运行模式: verify（只读核对, 不签到、不兑换）")
        else:
            logger.info(f"{LogEmoji.INFO} 运行模式: checkin（尝试签到）")

        timeout_env = (os.environ.get(self.ENV_CAPTCHA_TIMEOUT) or "").strip()
        if timeout_env:
            try:
                self.captcha_timeout = min(180, max(10, int(timeout_env)))
            except ValueError:
                logger.warning(f"{LogEmoji.WARNING} 环境变量 '{self.ENV_CAPTCHA_TIMEOUT}' 的值 '{timeout_env}' 无效, 使用默认 90 秒。")
        if self.captcha_api and self.captcha_key:
            logger.info(f"{LogEmoji.SUCCESS} 已启用 Turnstile 打码服务: {self.captcha_api}")
        else:
            logger.info(f"{LogEmoji.INFO} 未启用打码服务: 遇到 Turnstile 时将提示人工签到。")

        domains_env: Optional[str] = os.environ.get(self.ENV_DOMAINS)
        if domains_env:
            parsed_domains = self._parse_domains(domains_env)
            if parsed_domains:
                self.domains = parsed_domains
                logger.info(f"{LogEmoji.SUCCESS} 使用 '{self.ENV_DOMAINS}' 指定的域名: {', '.join(self.domains)}")
            else:
                logger.warning(f"{LogEmoji.WARNING} 环境变量 '{self.ENV_DOMAINS}' 为空，将使用默认域名。")

        if not exchange_plan_env:
            logger.warning(f"{LogEmoji.WARNING} 环境变量 '{self.ENV_EXCHANGE_PLAN}' 未设置，将使用默认兑换计划 {self.DEFAULT_EXCHANGE_PLAN}。")
            self.exchange_plan = self.DEFAULT_EXCHANGE_PLAN
        else:
            if exchange_plan_env in self.EXCHANGE_PLANS:
                self.exchange_plan = exchange_plan_env
                logger.info(f"{LogEmoji.SUCCESS} 使用指定的兑换计划: {self.exchange_plan}")
            else:
                logger.warning(f"{LogEmoji.WARNING} 环境变量 '{self.ENV_EXCHANGE_PLAN}' 的值 '{exchange_plan_env}' 无效，将使用默认兑换计划 {self.DEFAULT_EXCHANGE_PLAN}。")
                self.exchange_plan = self.DEFAULT_EXCHANGE_PLAN

        logger.info(f"{LogEmoji.INFO} 共加载了 {len(self.cookies_list)} 个 Cookie 用于签到。")
        for index, cookie in enumerate(self.cookies_list, 1):
            fields = self._cookie_fields(cookie)
            logger.info(f"{LogEmoji.INFO} Cookie #{index}: 长度 {len(cookie)}, 指纹 {self._cookie_fingerprint(cookie)}, 字段 [{', '.join(fields)}]")
            missing_fields = [field for field in self.REQUIRED_COOKIE_FIELDS if field not in fields]
            if missing_fields:
                logger.warning(f"{LogEmoji.WARNING} Cookie #{index} 缺少字段 {missing_fields}, 该 Cookie 结构不完整, 无法通过鉴权。")
        logger.info(f"{LogEmoji.INFO} 待尝试域名: {', '.join(self.domains)}")
        logger.info(f"{LogEmoji.INFO} 当前 {self.ENV_PUSH_KEY} {'已设置' if push_key_env else '未设置'}。")
        logger.info(f"{LogEmoji.INFO} 当前 {self.ENV_EXCHANGE_PLAN}: {self.exchange_plan}。")

        if verbose_env:
            verbose_env_lower = verbose_env.lower()
            if verbose_env_lower in ["true", "1", "yes", "y"]:
                self.verbose = True
            elif verbose_env_lower in ["false", "0", "no", "n"]:
                self.verbose = False
            else:
                logger.warning(f"{LogEmoji.WARNING} 环境变量 '{self.ENV_VERBOSE}' 的值 '{verbose_env}' 无效，将使用默认值 {self.DEFAULT_VERBOSE}。")

        logger.info(f"{LogEmoji.INFO} 当前 {self.ENV_VERBOSE}: {self.verbose}。")


class API:
    """API 调用"""

    CHECKIN_URL = APIEndpoint.CHECKIN.value
    CHECKIN_CHALLENGE_URL = APIEndpoint.CHECKIN_CHALLENGE.value
    STATUS_URL = APIEndpoint.STATUS.value
    POINTS_URL = APIEndpoint.POINTS.value
    EXCHANGE_URL = APIEndpoint.EXCHANGE.value

    """签到接口会比对请求设备与登录设备，平台不一致直接判定为自动化请求（code 4 / device-mismatch）"""
    USER_AGENTS = {
        "Windows": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/148.0.0.0 Safari/537.36",
        "Linux": "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/148.0.0.0 Safari/537.36",
        "Mac": "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/148.0.0.0 Safari/537.36",
        "Android": "Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/148.0.0.0 Mobile Safari/537.36",
        "iOS": "Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.0 Mobile/15E148 Safari/604.1",
    }

    DEFAULT_USER_AGENT = USER_AGENTS["Windows"]

    """服务端返回的登录设备名 -> USER_AGENTS 的键"""
    DEVICE_ALIASES = {
        "windows": "Windows",
        "linux": "Linux",
        "mac": "Mac",
        "macos": "Mac",
        "darwin": "Mac",
        "ios": "iOS",
        "iphone": "iOS",
        "ipad": "iOS",
        "android": "Android",
    }

    """打码平台（Turnstile-Solver 兼容接口）配置"""
    ENV_CAPTCHA_API = "CAPTCHA_API"
    ENV_CAPTCHA_KEY = "CAPTCHA_KEY"
    ENV_CAPTCHA_PROXY = "CAPTCHA_PROXY"
    ENV_CAPTCHA_TIMEOUT = "CAPTCHA_TIMEOUT"

    DEFAULT_CAPTCHA_TIMEOUT = 90
    CAPTCHA_POLL_INTERVAL = 1.0

    def __init__(
        self,
        domain: str,
        cookie_index: int = 0,
        verbose: bool = False,
        user_agent: str = "",
        captcha_api: str = "",
        captcha_key: str = "",
        captcha_proxy: str = "",
        captcha_http_proxy: str = "",
        captcha_timeout: int = DEFAULT_CAPTCHA_TIMEOUT,
    ):
        self.domain: str = domain
        self.cookie_index: int = cookie_index
        self.verbose: bool = verbose
        self.user_agent: str = user_agent or self.DEFAULT_USER_AGENT
        self.captcha_api: str = captcha_api
        self.captcha_key: str = captcha_key
        self.captcha_proxy: str = captcha_proxy
        self.captcha_http_proxy: str = captcha_http_proxy
        self.captcha_timeout: int = captcha_timeout
        self.headers: Dict[str, str] = self._get_headers()
        self.session = requests.Session()
        self.session.headers.update(self.headers)

    def __del__(self):
        """关闭 session"""
        self.close()

    def close(self) -> None:
        """关闭 session"""
        if hasattr(self, "session"):
            try:
                self.session.close()
            except Exception as e:
                logger.error(f"{LogEmoji.ERROR} 关闭 session 时发生错误: {e}")

    def __enter__(self):
        """进入上下文管理器"""
        return self

    def __exit__(self, exc_type, exc_val, exc_tb):
        """退出上下文管理器"""
        self.close()
        return False

    def _get_headers(self) -> Dict[str, str]:
        """获取请求头"""
        return {
            "referer": f"https://{self.domain}/console/checkin",
            "origin": f"https://{self.domain}",
            "user-agent": self.user_agent,
            "content-type": "application/json;charset=UTF-8",
        }

    def _set_user_agent(self, user_agent: str) -> None:
        """切换请求 UA，同步实例头与 session 头"""
        self.user_agent = user_agent
        self.headers["user-agent"] = user_agent
        self.session.headers.update({"user-agent": user_agent})

    @classmethod
    def _user_agent_for_device(cls, device: Optional[str]) -> str:
        """按服务端给出的登录设备挑一个同平台 UA"""
        if not device:
            return ""
        return cls.USER_AGENTS.get(cls.DEVICE_ALIASES.get(str(device).strip().lower(), ""), "")

    def _request_json(self, url: str, method: str, data: Optional[Dict] = None, cookies: str = "") -> Optional[Dict]:
        """请求并解析 JSON；若服务端判定设备不匹配，按它给出的登录设备换 UA 重试一次"""
        payload = self._parse_json(self._make_request(url, method, data, cookies))

        if not isinstance(payload, dict) or payload.get("reason") != "device-mismatch":
            return payload

        login_device = payload.get("loginDevice")
        user_agent = self._user_agent_for_device(login_device)
        if not user_agent or user_agent == self.user_agent:
            self._log("warning", LogEmoji.WARNING, f"服务端判定设备不匹配（登录设备 {login_device}），本地没有匹配的 UA，可用 '{Config.ENV_USER_AGENT}' 显式指定", force=True)
            return payload

        self._log("warning", LogEmoji.WARNING, f"服务端判定设备不匹配（登录设备 {login_device}），已切换请求 UA 重试", force=True)
        self._set_user_agent(user_agent)
        return self._parse_json(self._make_request(url, method, data, cookies))

    def _log(self, level: str, emoji: str, message: str, force: bool = False) -> None:
        """统一日志输出方法"""

        log_message = f"{LogEmoji.COOKIE}[{self.cookie_index}] {LogEmoji.DOMAIN}[{self.domain}] {emoji} {message}"

        if force or self.verbose:
            if level == "info":
                logger.info(log_message)
            elif level == "warning":
                logger.warning(log_message)
            elif level == "error":
                logger.error(log_message)

    def _get_full_url(self, path: str) -> str:
        """获取完整 URL"""
        return f"https://{self.domain}{path}"

    def _make_request(self, url: str, method: str, data: Optional[Dict] = None, cookies: str = "") -> Optional[requests.Response]:
        """发送 HTTP 请求"""
        session_headers = self.headers.copy()
        session_headers["cookie"] = cookies

        try:
            if method.upper() == "POST":
                response = self.session.post(url, headers=session_headers, json=data, timeout=(60, 120))
            elif method.upper() == "GET":
                response = self.session.get(url, headers=session_headers, timeout=(60, 120))
            else:
                self._log("error", LogEmoji.ERROR, f"不支持的 HTTP 方法: {method}", force=True)
                return None

            if not response.ok:
                self._log("warning", LogEmoji.WARNING, f"向 {url} 发起的请求失败，状态码 {response.status_code}。响应内容: {response.text}", force=True)
                return None
            return response
        except requests.exceptions.RequestException as e:
            self._log("error", LogEmoji.ERROR, f"向 {url} 发起请求时发生网络错误: {self._redact(str(e), cookies)}", force=True)
            return None

    @staticmethod
    def _redact(text: str, secret: str) -> str:
        """异常信息可能带出请求头原文，抹掉其中的 Cookie"""
        return text.replace(secret, "***") if secret else text

    def _parse_json(self, response: Optional[requests.Response]) -> Optional[Dict]:
        """解析响应 JSON，失败时输出原始响应体"""
        if response is None:
            return None

        try:
            return response.json()
        except ValueError:
            self._log("error", LogEmoji.ERROR, f"响应不是合法 JSON，状态码 {response.status_code}。响应内容: {response.text[:500]}", force=True)
            return None

    def _get_checkin_data(self) -> Dict[str, str]:
        """获取签到数据"""
        return {"token": self.domain}

    """前端 proof 算法的盐值，来自 checkinProof 实现"""
    PROOF_SALT = "glados-observe-v1"

    """服务端要求 challenge 下发后至少等待 2.5 秒才提交"""
    CHALLENGE_MIN_DELAY = 2.5

    @classmethod
    def _checkin_proof(cls, nonce: str) -> str:
        """proof = SHA256(nonce + '.' + salt)"""
        return hashlib.sha256(f"{nonce}.{cls.PROOF_SALT}".encode("utf-8")).hexdigest()

    def _get_challenge(self, cookies: str) -> Optional[Dict]:
        """获取签到挑战（nonce 等），失败返回 None"""
        url = self._get_full_url(self.CHECKIN_CHALLENGE_URL)
        data = self._request_json(url, "GET", None, cookies)
        if not isinstance(data, dict):
            return None
        if data.get("code") != 0 or not data.get("nonce"):
            self._log("warning", LogEmoji.WARNING, f"获取签到挑战失败: {data}", force=True)
            return None
        return data

    def _build_checkin_payload(self, cookies: str) -> Optional[Dict[str, str]]:
        """按前端流程拼出带挑战凭证的签到请求体"""
        challenge = self._get_challenge(cookies)
        if challenge is None:
            return None

        nonce = challenge["nonce"]
        turnstile = challenge.get("turnstile")
        if turnstile:
            token = self._solve_turnstile(turnstile, nonce)
            if not token:
                # 没有可用打码服务时，这属于「需要人工」，不是故障
                self._log("warning", LogEmoji.WARNING, "本次签到要求 Cloudflare Turnstile 人机验证, 且未配置可用的打码服务; 请在浏览器手动签到一次", force=True)
                return None

        # 前端同样会等待 challenge 下发后至少 2.5 秒
        time.sleep(self.CHALLENGE_MIN_DELAY)

        payload = {
            "token": self.domain,
            "nonce": nonce,
            "proof": self._checkin_proof(nonce),
            "tsState": "ok" if turnstile else "off",
        }
        if turnstile:
            payload["turnstile"] = token
        return payload

    @staticmethod
    def _turnstile_sitekey(turnstile) -> str:
        """挑战里的 turnstile 字段可能是 sitekey 字符串，也兼容 {"sitekey": ...} 形态"""
        if isinstance(turnstile, str):
            return turnstile.strip()
        if isinstance(turnstile, dict):
            return str(turnstile.get("sitekey") or "").strip()
        return ""

    def _solve_turnstile(self, turnstile, nonce: str) -> str:
        """调用打码平台解 Turnstile，返回 token；未配置或失败均返回空串"""
        sitekey = self._turnstile_sitekey(turnstile)
        if not sitekey:
            self._log("warning", LogEmoji.WARNING, f"挑战响应里的 turnstile 字段无法解析为 sitekey: {turnstile!r}", force=True)
            return ""

        api_base = self.captcha_api.strip().rstrip("/")
        api_key = self.captcha_key.strip()
        if not api_base or not api_key:
            self._log("info", LogEmoji.INFO, f"未配置 '{self.ENV_CAPTCHA_API}' / '{self.ENV_CAPTCHA_KEY}', 跳过打码", force=True)
            return ""

        headers = {"Authorization": f"Bearer {api_key}", "user-agent": self.user_agent}
        params = {
            "url": f"https://{self.domain}/console/checkin",
            "sitekey": sitekey,
            "action": "checkin",
            "cdata": nonce,
            "timeout": str(self.captcha_timeout),
        }
        if self.captcha_proxy.strip():
            params["proxy"] = self.captcha_proxy.strip()

        try:
            submit = requests.get(f"{api_base}/turnstile", params=params, headers=headers, timeout=(10, 30), proxies=self._captcha_http_proxies())
            payload = submit.json()
        except (requests.exceptions.RequestException, ValueError) as error:
            self._log("warning", LogEmoji.WARNING, f"提交打码任务失败: {error}", force=True)
            return ""

        task_id = payload.get("taskId")
        if payload.get("errorId") != 0 or not task_id:
            self._log("warning", LogEmoji.WARNING, f"打码平台拒绝任务: {payload}", force=True)
            return ""

        self._log("info", LogEmoji.INFO, f"已提交打码任务 {task_id}, 等待 Turnstile token", force=True)
        # 本地等待要比平台的 timeout 宽一点：平台自己也按 timeout 计时，同时到点必然拿不到结果
        deadline = time.time() + self.captcha_timeout + 30
        last_status = None
        polls = 0
        while time.time() < deadline:
            time.sleep(self.CAPTCHA_POLL_INTERVAL)
            polls += 1
            try:
                poll = requests.get(f"{api_base}/result", params={"id": task_id}, headers=headers, timeout=(10, 30), proxies=self._captcha_http_proxies())
                result = poll.json()
            except (requests.exceptions.RequestException, ValueError) as error:
                self._log("warning", LogEmoji.WARNING, f"轮询打码结果失败: {error}", force=True)
                return ""

            status = result.get("status")
            if status != last_status and status != "ready":
                self._log("info", LogEmoji.INFO, f"打码任务 {task_id} 状态: {status} {result.get('errorCode') or ''}", force=True)
                last_status = status

            if status == "ready":
                token = (result.get("solution") or {}).get("token", "")
                if token:
                    self._log("info", LogEmoji.SUCCESS, f"打码成功, 已取得 Turnstile token (耗时 {result.get('elapsed_time', '?')}s, 轮询 {polls} 次)", force=True)
                    return token
                self._log("warning", LogEmoji.WARNING, f"打码返回 ready 但没有 token: {result}", force=True)
                return ""
            if result.get("errorId") == 1:
                self._log("warning", LogEmoji.WARNING, f"打码失败: {result.get('errorCode')} {result.get('errorDescription', '')}", force=True)
                return ""

        self._log("warning", LogEmoji.WARNING, f"打码等待超时（{polls} 次轮询）: 平台未产出 token。若日志里长时间处于 processing, 通常是目标站点整页 Cloudflare 验证导致节点拿不到 token, 需要配置 '{self.ENV_CAPTCHA_PROXY}'", force=True)
        return ""

    def _captcha_http_proxies(self) -> Optional[Dict[str, str]]:
        """访问打码平台本身用的代理（与其工作代理无关）"""
        proxy = (self.captcha_http_proxy or "").strip()
        return {"http": proxy, "https": proxy} if proxy else None

    @log_method
    def checkin(self, cookies: str) -> Dict[str, Union[str, CheckinStatus]]:
        """执行签到"""
        url = self._get_full_url(self.CHECKIN_URL)
        result = {
            "status": "签到失败",
            "points": "0",
            "message": "",
            "code": CheckinStatus.FAILURE,
        }

        checkin_data = self._build_checkin_payload(cookies)
        if checkin_data is None:
            result["message"] = "需要人工完成人机验证"
            self._log("warning", LogEmoji.WARNING, "本次签到需要 Cloudflare Turnstile 人机验证, 请在浏览器手动签到一次; 不计入故障", force=True)
            result["code"] = CheckinStatus.HUMAN_REQUIRED
            result["status"] = "需人工验证"
            return result

        data = self._request_json(url, "POST", checkin_data, cookies)

        if data is None:
            self._log("warning", LogEmoji.WARNING, "签到失败", force=True)
            result["message"] = "网络请求失败或响应无法解析"
            return result

        code = data.get("code", -2)
        message = data.get("message", "无消息字段")
        points = str(data.get("points", 0))

        if code == CheckinStatus.SUCCESS.value:
            self._log("info", LogEmoji.SUCCESS, f"{{ code : {code}, points : {points}, message : {message} }}")
            result["code"] = CheckinStatus.SUCCESS
            result["status"] = "签到成功"
            result["points"] = points
            result["message"] = message
        elif code == CheckinStatus.REPEAT.value:
            self._log("info", LogEmoji.REPEAT, f"{{ code : {code}, message : {message} }}", force=True)
            result["code"] = CheckinStatus.REPEAT
            result["status"] = "重复签到"
            result["points"] = "0"
            result["message"] = message
        elif code == 5:
            self._log("warning", LogEmoji.WARNING, f"{{ code : {code}, message : {message} }}", force=True)
            result["code"] = CheckinStatus.FAILURE
            result["status"] = "签到失败"
            result["message"] = message or "Cloudflare 人机验证失败"
        else:
            self._log("info", LogEmoji.FAIL, f"{{ code : {code}, message : {message} }}", force=True)
            result["code"] = CheckinStatus.FAILURE
            result["status"] = "签到失败"
            result["points"] = "0"
            result["message"] = message

        return result

    @log_method
    def get_status(self, cookies: str) -> Tuple[str, int]:
        """获取状态"""

        url = self._get_full_url(self.STATUS_URL)
        data = self._request_json(url, "GET", None, cookies)

        if data is None:
            self._log("warning", LogEmoji.WARNING, "获取状态失败", force=True)
            return "None 天", -2

        code = data.get("code", -2)
        left_days = (data.get("data") or {}).get("leftDays", None)

        if left_days is not None:
            left_days_int = int(float(left_days))
            self._log("info", LogEmoji.SUCCESS, f"{{ code : {code}, leftDays : {left_days_int} 天}}")
            return f"{left_days_int} 天", code
        else:
            self._log("info", LogEmoji.FAIL, f"{{ code : {code}, leftDays : {left_days} 天}}", force=True)
            return "None 天", code

    @log_method
    def get_points(self, cookies: str) -> Tuple[str, int]:
        """获取积分"""
        url = self._get_full_url(self.POINTS_URL)
        data = self._request_json(url, "GET", None, cookies)

        if data is None:
            self._log("warning", LogEmoji.WARNING, "获取积分失败", force=True)
            return "None 积分", 0

        code = data.get("code", -2)
        points = data.get("points", None)

        if points is not None:
            points_int = int(float(points))
            self._log("info", LogEmoji.SUCCESS, f"{{ code : {code}, points : {points_int} 积分}}")
            return f"{points_int} 积分", points_int
        else:
            self._log("info", LogEmoji.FAIL, f"{{ code : {code}, points : {points} 积分}}", force=True)
            return "None 积分", 0

    @log_method
    def get_ledger(self, cookies: str) -> Dict[str, object]:
        """只读解析积分流水：当天签到入账与连续天数"""
        url = self._get_full_url(self.POINTS_URL)
        data = self._request_json(url, "GET", None, cookies)
        if not isinstance(data, dict) or data.get("code") not in (0, "0"):
            return {}

        history = data.get("history") or []
        today = time.strftime("%Y-%m-%d", time.localtime())

        today_points = 0.0
        latest_date = None
        for item in history:
            if item.get("business") != "system:checkin":
                continue
            day = item.get("detail")
            if not isinstance(day, str):
                continue
            if latest_date is None or day > latest_date:
                latest_date = day
            if day == today:
                try:
                    today_points += float(item.get("change") or 0)
                except (TypeError, ValueError):
                    pass

        streak = data.get("streak")
        if streak is None and latest_date:
            streak = None  # 接口没给就不猜
        return {
            "today_points": int(today_points) if today_points else 0,
            "latest_date": latest_date,
            "streak": streak,
        }

    @log_method
    def exchange(self, cookies: str, plan: str) -> str:
        """执行兑换"""
        url = self._get_full_url(self.EXCHANGE_URL)
        data = self._request_json(url, "POST", {"planType": plan}, cookies)

        if data is None:
            self._log("warning", LogEmoji.WARNING, "兑换失败", force=True)
            return "兑换失败"

        code = data.get("code", -2)
        message = data.get("message", "未知错误")

        if code == 0:
            self._log("info", LogEmoji.SUCCESS, f"{{ code : {code}, message : {message} }}")
            return f"兑换成功: {plan}"
        else:
            self._log("info", LogEmoji.FAIL, f"{{ code : {code}, message : {message} }}", force=True)
            return f"兑换失败: {message}"


@dataclass()
class CheckinResult:
    """签到结果"""

    cookie_index: int
    domain: str
    status: str = "签到失败"
    points: str = "0"
    days: str = "None"
    points_total: str = "None"
    exchange: str = "未兑换"
    code: CheckinStatus = CheckinStatus.FAILURE  # 0: 成功, 1: 重复, -2: 失败, -3: 域名不适用

    def to_dict(self) -> Dict[str, Union[str, CheckinStatus]]:
        result_dict = asdict(self)
        return result_dict


class PushService:
    """推送服务"""

    def __init__(self, config: Optional[Config]):
        self.config = config

    def send(self, title: str, content: str) -> bool:
        """发送推送"""
        if not self.config or not self.config.push_key:
            logger.info(f"{LogEmoji.WARNING} 未设置推送密钥，跳过推送通知。")
            return False

        try:
            pushdeer = PushDeer(pushkey=self.config.push_key)
            pushdeer.send_text(title, desp=content)
            logger.info(f"{LogEmoji.SUCCESS} 推送通知发送成功。")
            return True
        except Exception as e:
            logger.error(f"{LogEmoji.ERROR} 发送推送通知失败: {e}")
            return False


class Checker:
    """签到"""

    def __init__(self, config: Config):
        self.config = config
        self.results = []

    def _log(self, cookie_idx: int, domain: str, emoji: str, message: str, force: bool = False) -> None:
        """统一日志输出方法"""

        if self.config.verbose or force:
            logger.info(f"{LogEmoji.COOKIE}[{cookie_idx}] {LogEmoji.DOMAIN}[{domain}] {emoji} {message}")

    def checkin_all(self):
        """执行所有签到任务"""
        cookie_count = len(self.config.cookies_list)
        domain_count = len(self.config.domains)
        total_tasks = cookie_count * domain_count
        task_idx = 0

        logger.info(f"{LogEmoji.INFO} 共 {cookie_count} 个 Cookie, {domain_count} 个域名, 共 {total_tasks} 个任务")

        for cookie_idx, cookie in enumerate(self.config.cookies_list, 1):
            logger.info(f"{LogEmoji.START} ========== 开始处理 Cookie {cookie_idx} ==========")
            cookie_results: List[CheckinResult] = []
            completed_domain: Optional[str] = None

            for domain in self.config.domains:
                task_idx += 1
                logger.info(f"{LogEmoji.INFO} ----- 任务 {task_idx}/{total_tasks}: {LogEmoji.COOKIE}[{cookie_idx}] on {LogEmoji.DOMAIN}[{domain}] -----")

                result = self._checkin_on_domain(cookie, cookie_idx, domain, completed_domain is not None)
                self.results.append(result)
                cookie_results.append(result)

                # 只要该域名认可这份 Cookie，就说明后续域名很可能是同一账号，不再重复签到/打码
                if result.code in (CheckinStatus.SUCCESS, CheckinStatus.REPEAT, CheckinStatus.HUMAN_REQUIRED):
                    completed_domain = domain

                result_message = f"结果: {result.status}"
                if result.code == CheckinStatus.SUCCESS:
                    if self.config.verbose:
                        result_message = f"结果: {result.status}, 获得 {result.points} 积分, 剩余 {result.days}, 总 {result.points_total}, {result.exchange}"
                    self._log(cookie_idx, domain, LogEmoji.SUCCESS, result_message, force=True)
                elif result.code == CheckinStatus.REPEAT:
                    self._log(cookie_idx, domain, LogEmoji.REPEAT, result_message, force=True)
                elif result.code == CheckinStatus.NOT_APPLICABLE:
                    self._log(cookie_idx, domain, LogEmoji.INFO, result_message, force=True)
                else:
                    self._log(cookie_idx, domain, LogEmoji.WARNING, result_message, force=True)

            self._resolve_unmatched_domains(cookie_idx, cookie_results)

    def _resolve_unmatched_domains(self, cookie_idx: int, cookie_results: List[CheckinResult]) -> None:
        """各域名的 Cookie 不通用：只要在任一域名上通过鉴权，其余域名的失败就不算故障"""
        if all(result.code in (CheckinStatus.FAILURE, CheckinStatus.NOT_APPLICABLE) for result in cookie_results) and any(
            result.code == CheckinStatus.FAILURE for result in cookie_results
        ):
            tried = ", ".join(result.domain for result in cookie_results)
            logger.error(f"{LogEmoji.COOKIE}[{cookie_idx}] {LogEmoji.ERROR} 该 Cookie 在 {tried} 上均返回 -2 未授权: Cookie 已失效，或不属于以上任何域名，请重新登录后获取最新 Cookie。")
            return

        human_domains = [result.domain for result in cookie_results if result.code == CheckinStatus.HUMAN_REQUIRED]
        if human_domains:
            logger.warning(f"{LogEmoji.WARNING} {LogEmoji.COOKIE}[{cookie_idx}] 域名 {', '.join(human_domains)} 需要人机验证, 脚本无法代办; 请用浏览器打开签到页手动签到一次, 其余域名不受影响。")

        for result in cookie_results:
            if result.code == CheckinStatus.FAILURE:
                result.code = CheckinStatus.NOT_APPLICABLE
                result.status = "域名不适用"
                result.exchange = "未兑换"
                self._log(cookie_idx, result.domain, LogEmoji.INFO, "该 Cookie 不属于此域名, 已跳过（不计入失败）", force=True)
            elif result.code == CheckinStatus.HUMAN_REQUIRED:
                result.exchange = "未兑换"

    def _checkin_on_domain(self, cookie: str, cookie_idx: int, domain: str, already_completed: bool = False) -> CheckinResult:
        result = CheckinResult(cookie_idx, domain)

        with API(
            domain,
            cookie_idx,
            verbose=self.config.verbose,
            user_agent=self.config.user_agent,
            captcha_api=self.config.captcha_api,
            captcha_key=self.config.captcha_key,
            captcha_proxy=self.config.captcha_proxy,
            captcha_http_proxy=self.config.captcha_http_proxy,
            captcha_timeout=self.config.captcha_timeout,
        ) as api:
            # 1. 获取状态：同时判断该域名是否认可这份 Cookie
            self._log(cookie_idx, domain, LogEmoji.STATUS, "查询剩余天数")
            days_str, status_code = api.get_status(cookie)
            result.days = days_str

            if status_code != CheckinStatus.SUCCESS.value:
                # 保持失败语义，是否算故障由 _resolve_unmatched_domains 在整份 Cookie 的维度上判定
                self._log(cookie_idx, domain, LogEmoji.WARNING, "该域名未通过鉴权, 不再发送签到/积分/兑换请求", force=True)
                return result

            if already_completed:
                # glados.cloud / glados.space / glados.network 同属一个账号与积分池，重复签到与兑换没有意义
                result.code = CheckinStatus.NOT_APPLICABLE
                result.status = "同账号已处理"
                result.exchange = "未兑换"
                self._log(cookie_idx, domain, LogEmoji.INFO, "与已处理域名同属一个账号, 跳过重复签到与兑换", force=True)
                return result

            # 2. 签到
            self._log(cookie_idx, domain, LogEmoji.CHECKIN, "执行签到")
            checkin_result = api.checkin(cookie)
            result.status = checkin_result["status"]
            result.points = checkin_result.get("points", "0")
            result.code = checkin_result.get("code", CheckinStatus.FAILURE)

            # 3. 获取积分
            self._log(cookie_idx, domain, LogEmoji.POINTS, "查询总积分")
            points_str, points_num = api.get_points(cookie)
            result.points_total = points_str

            # 4. 执行兑换
            required_points = self.config.EXCHANGE_PLANS.get(self.config.exchange_plan, 500)
            if points_num < required_points:
                result.exchange = f"积分不足, 未兑换 {self.config.exchange_plan}: 当前 {points_num}, 需要 {required_points}"
                self._log(cookie_idx, domain, LogEmoji.INFO, result.exchange, force=True)
            else:
                self._log(
                    cookie_idx,
                    domain,
                    LogEmoji.EXCHANGE,
                    f"开始兑换 {self.config.exchange_plan} (需要 {required_points} 积分)",
                )
                result.exchange = api.exchange(cookie, self.config.exchange_plan)

        return result

    def get_results(self) -> List[Dict[str, str]]:
        """获取所有结果"""
        return [result.to_dict() for result in self.results]

    def _ledger_today(self, cookie: str, cookie_idx: int, domain: str) -> Optional[Dict[str, object]]:
        """只读核对：状态、积分、当天是否已有签到入账"""
        with API(
            domain,
            cookie_idx,
            verbose=self.config.verbose,
            user_agent=self.config.user_agent,
        ) as api:
            self._log(cookie_idx, domain, LogEmoji.STATUS, "只读查询状态")
            days_str, status_code = api.get_status(cookie)
            if status_code != CheckinStatus.SUCCESS.value:
                self._log(cookie_idx, domain, LogEmoji.WARNING, "该域名未通过鉴权", force=True)
                return None

            points_str, points_num = api.get_points(cookie)
            ledger = api.get_ledger(cookie)
            return {
                "domain": domain,
                "days": days_str,
                "points": points_str,
                "points_num": points_num,
                "ledger": ledger,
            }

    def verify_all(self) -> None:
        """只读核对：不签到、不兑换，只报告账号状态与当天入账"""
        cookie_count = len(self.config.cookies_list)
        logger.info(f"{LogEmoji.INFO} 共 {cookie_count} 个 Cookie, {len(self.config.domains)} 个域名, 只读核对")

        for cookie_idx, cookie in enumerate(self.config.cookies_list, 1):
            logger.info(f"{LogEmoji.START} ========== 核对 Cookie {cookie_idx} ==========")
            checked = None
            tried = []
            for domain in self.config.domains:
                tried.append(domain)
                info = self._ledger_today(cookie, cookie_idx, domain)
                if info:
                    checked = info
                    break
                self._log(cookie_idx, domain, LogEmoji.INFO, "该域名不认可这份 Cookie, 继续尝试下一个", force=True)

            if not checked:
                logger.error(f"{LogEmoji.COOKIE}[{cookie_idx}] {LogEmoji.ERROR} 在 {', '.join(tried)} 上均未通过鉴权: Cookie 已失效, 请重新登录后更新 Secret。")
                self.results.append(CheckinResult(cookie_idx, tried[0] if tried else "-", status="Cookie 失效", code=CheckinStatus.FAILURE))
                continue

            ledger = checked["ledger"] or {}
            today = ledger.get("today_points")
            streak = ledger.get("streak")
            if today:
                status = f"今日已入账 +{today}"
                code = CheckinStatus.SUCCESS
            else:
                status = "今日尚未入账（请在浏览器签到）"
                code = CheckinStatus.HUMAN_REQUIRED

            result = CheckinResult(
                cookie_idx,
                checked["domain"],
                status=status,
                days=str(checked["days"]),
                points_total=str(checked["points"]),
                exchange=f"连续签到 {streak} 天" if streak is not None else "未兑换",
                code=code,
            )
            self.results.append(result)
            self._log(cookie_idx, checked["domain"], LogEmoji.SUCCESS if today else LogEmoji.WARNING, status, force=True)

    def format_verify_results(self) -> Tuple[str, str, str]:
        """只读核对的总结"""
        results = self.get_results()
        ok = sum(1 for r in results if r["code"] == CheckinStatus.SUCCESS)
        pending = sum(1 for r in results if r["code"] == CheckinStatus.HUMAN_REQUIRED)
        bad = sum(1 for r in results if r["code"] == CheckinStatus.FAILURE)

        title = f"GLaDOS 核对, 已入账{ok}, 待签到{pending}, Cookie 失效{bad}"
        lines = [
            f"#{i} {r['status']} | 剩余 {r['days']} | 总积分 {r['points_total']} | {r['exchange']}"
            for i, r in enumerate(results, 1)
        ]
        content = "\n".join(lines)
        return title, content, content

    def format_results(self) -> Tuple[str, str, str]:
        """格式化结果"""
        results = self.get_results()

        success_count = sum(1 for r in results if r["code"] == CheckinStatus.SUCCESS)
        repeat_count = sum(1 for r in results if r["code"] == CheckinStatus.REPEAT)
        fail_count = sum(1 for r in results if r["code"] == CheckinStatus.FAILURE)
        skip_count = sum(1 for r in results if r["code"] == CheckinStatus.NOT_APPLICABLE)
        human_count = sum(1 for r in results if r["code"] == CheckinStatus.HUMAN_REQUIRED)

        title = f"GLaDOS 签到, 成功{success_count}, 失败{fail_count}, 重复{repeat_count}"
        if skip_count:
            title += f", 跳过{skip_count}"
        if human_count:
            title += f", 需人工验证{human_count}"

        send_content_lines = []
        log_content_lines = []
        for i, res in enumerate(results, 1):
            line = f"#{i} P:{res['points']} 剩余:{res['days']} 总积分:{res['points_total']} | {res['status']} | {res['exchange']}"
            send_content_lines.append(line)

            if self.config.verbose:
                log_line = line
            else:
                log_line = f"#{i} {res['status']}"
            log_content_lines.append(log_line)

        content = "\n".join(send_content_lines)
        log_content = "\n".join(log_content_lines)
        return title, content, log_content


# 初始化日志
logger = init_logger()


def main() -> int:
    """主函数，返回进程退出码"""
    config: Optional[Config] = None
    failed = True
    human_required = False
    title, content = "# 脚本执行出错", ""

    try:
        # 1. 加载配置
        logger.info(f"{LogEmoji.START} 步骤 1: 加载配置")
        config = Config()

        if not config.cookies_list:
            logger.error(f"{LogEmoji.ERROR} 未找到有效的 Cookie, 退出程序。")
            title, content = "# 未找到 cookies!", ""
        else:
            checker = Checker(config)
            if config.mode == "verify":
                # 2. 只读核对
                logger.info(f"{LogEmoji.START} 步骤 2: 只读核对（不签到、不兑换）")
                checker.verify_all()

                logger.info(f"{LogEmoji.START} 步骤 3: 格式化结果")
                title, content, log_content = checker.format_verify_results()
                logger.info(f"\n{LogEmoji.END}========== 核对总结 ==========\n{title}\n{log_content}")

                failed = any(result.code == CheckinStatus.FAILURE for result in checker.results)
            else:
                # 2. 执行签到
                logger.info(f"{LogEmoji.START} 步骤 2: 执行签到")
                checker.checkin_all()

                # 3. 格式化结果
                logger.info(f"{LogEmoji.START} 步骤 3: 格式化结果")
                title, content, log_content = checker.format_results()
                logger.info(f"\n{LogEmoji.END}========== 签到总结 ==========\n{title}\n{log_content}")

                failed = any(result.code == CheckinStatus.FAILURE for result in checker.results)
                human_required = any(result.code == CheckinStatus.HUMAN_REQUIRED for result in checker.results)
    except Exception as e:
        logger.error(f"{LogEmoji.ERROR} 主程序执行过程中发生未预期的错误: {e}")
        title, content = "# 脚本执行出错", str(e)

    # 4. 发送推送
    logger.info(f"{LogEmoji.START} 步骤 4: 发送推送")
    PushService(config).send(title, content)

    if failed:
        logger.error(f"{LogEmoji.ERROR} 存在签到失败的任务, 以退出码 1 结束。")
        return 1

    if human_required:
        logger.warning(f"{LogEmoji.WARNING} 有域名要求人机验证, 脚本无法代办; 本次不算故障, 但请手动签到一次。")
    logger.info(f"{LogEmoji.END} 签到完成")
    return 0


if __name__ == "__main__":
    sys.exit(main())
