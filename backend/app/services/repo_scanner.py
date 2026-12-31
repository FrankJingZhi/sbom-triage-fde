"""Git 仓库 Trivy 在线扫描：输入校验、子进程、报告与 Redis 进度。

Git/Trivy 均以 ``shell=False`` 参数数组执行。仓库 URL 在 API 与 Worker
两侧都经过同一套 SSRF 校验；扫描报告写入 API/Worker 共享目录，克隆源码
只存在于任务级 TemporaryDirectory 中。
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
import logging
import os
import re
import shutil
import socket
import subprocess
import tempfile
from contextlib import nullcontext
from pathlib import Path
from typing import Any
from urllib.parse import quote, urlsplit

from app.services.batch_progress import get_redis, utc_now_iso

logger = logging.getLogger(__name__)

_BACKEND_DIR = Path(__file__).resolve().parents[2]
_TASK_ID_PATTERN = re.compile(r"^[A-Za-z0-9_-]{6,64}$")
_GIT_REF_PATTERN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._/\-]{0,127}$")
_TRUTHY = frozenset({"1", "true", "yes"})
_FAKE_IP_NETWORK = ipaddress.ip_network("198.18.0.0/15")

SCAN_PROGRESS_TTL_SECONDS = 86400
SCAN_CRED_TTL_SECONDS = 300
SCAN_STAGE_LABELS: dict[str, str] = {
    "queued": "仓库扫描任务已排队",
    "cloning": "正在浅克隆 Git 仓库",
    "scanning": "正在使用 Trivy 扫描仓库",
    "ingesting": "正在解析报告并入库",
    "completed": "仓库扫描完成",
    "failed": "仓库扫描失败",
}


class ScannerValidationError(ValueError):
    """仓库 URL、Git ref、scan_id 或 task_id 不合法。"""


class ScannerUnavailableError(RuntimeError):
    """运行环境缺少 Git/Trivy 等必要二进制。"""


class ScannerExecutionError(RuntimeError):
    """Git 克隆、Trivy 执行或报告文件校验失败。"""


def _env_truthy(name: str) -> bool:
    return os.getenv(name, "").strip().lower() in _TRUTHY


def _positive_timeout(name: str, default: int) -> int:
    raw = os.getenv(name, "").strip()
    if not raw:
        return default
    try:
        value = int(raw)
    except ValueError:
        value = -1
    if value <= 0:
        logger.warning("[REPO-SCAN] %s=%r 非法，回退默认 %s 秒", name, raw, default)
        return default
    return value


def _resolve_host_ips(hostname: str) -> set[str]:
    """解析主机全部 A/AAAA 地址；单独封装便于测试与审计。"""
    records = socket.getaddrinfo(hostname, None, type=socket.SOCK_STREAM)
    return {
        record[4][0].split("%", 1)[0]
        for record in records
        if record[4]
    }


def _is_blocked_ip(
    value: str | ipaddress.IPv4Address | ipaddress.IPv6Address,
    *,
    allow_fake_ip: bool = False,
) -> bool:
    ip = value if isinstance(value, (ipaddress.IPv4Address, ipaddress.IPv6Address)) else (
        ipaddress.ip_address(str(value).split("%", 1)[0])
    )
    if (
        allow_fake_ip
        and isinstance(ip, ipaddress.IPv4Address)
        and ip in _FAKE_IP_NETWORK
    ):
        return False
    return (
        not ip.is_global
        or ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
    )


def validate_repo_url(repo_url: str) -> str:
    """校验可扫描的 Git HTTP(S) URL，并阻断本机/内网 SSRF。"""
    if not isinstance(repo_url, str) or not repo_url:
        raise ScannerValidationError("repo_url 不能为空")
    if len(repo_url) > 512:
        raise ScannerValidationError("repo_url 长度不能超过 512 字符")
    if repo_url.startswith("-"):
        raise ScannerValidationError("repo_url 不能以 - 开头")
    if any(char.isspace() or ord(char) < 32 or ord(char) == 127 for char in repo_url):
        raise ScannerValidationError("repo_url 不能包含空白或控制字符")

    try:
        parsed = urlsplit(repo_url)
        # 访问 port 可触发 urllib 对非法端口的延迟校验。
        _ = parsed.port
    except ValueError as exc:
        raise ScannerValidationError(f"repo_url 格式非法：{exc}") from exc

    scheme = parsed.scheme.lower()
    allowed_schemes = {"https"}
    if _env_truthy("TRIVY_ALLOW_HTTP_GIT"):
        allowed_schemes.add("http")
    if scheme not in allowed_schemes:
        suffix = "https/http" if "http" in allowed_schemes else "https"
        raise ScannerValidationError(f"repo_url 仅允许 {suffix} 协议")
    if parsed.username is not None or parsed.password is not None:
        raise ScannerValidationError("repo_url 不允许包含用户名或密码")

    hostname = (parsed.hostname or "").lower().rstrip(".")
    if not hostname:
        raise ScannerValidationError("repo_url 必须包含有效主机名")
    if not parsed.path.strip("/"):
        raise ScannerValidationError("repo_url 必须包含仓库路径，例如 /owner/repo")

    allowed_internal = {
        item.strip().lower().rstrip(".")
        for item in os.getenv("TRIVY_ALLOWED_INTERNAL_HOSTS", "").split(",")
        if item.strip()
    }
    if hostname in allowed_internal:
        return repo_url

    if (
        hostname in {"localhost", "local", "internal"}
        or hostname.endswith(".localhost")
        or hostname.endswith(".local")
        or hostname.endswith(".internal")
    ):
        raise ScannerValidationError("repo_url 禁止访问本机或内部域名")

    try:
        literal_ip = ipaddress.ip_address(hostname.split("%", 1)[0])
    except ValueError:
        literal_ip = None
    if literal_ip is not None:
        if _is_blocked_ip(literal_ip):
            raise ScannerValidationError("repo_url 禁止访问本机、内网或保留 IP 地址")
        return repo_url

    try:
        resolved_ips = _resolve_host_ips(hostname)
    except (socket.gaierror, OSError) as exc:
        raise ScannerValidationError(f"repo_url 主机 DNS 解析失败：{exc}") from exc
    if not resolved_ips:
        raise ScannerValidationError("repo_url 主机未解析到任何 IP 地址")
    try:
        parsed_ips = [
            ipaddress.ip_address(str(ip).split("%", 1)[0]) for ip in resolved_ips
        ]
    except ValueError as exc:
        raise ScannerValidationError("repo_url 的 DNS 解析结果包含非法 IP 地址") from exc
    allow_fake_ip = _env_truthy("TRIVY_ALLOW_FAKE_IP_DNS")
    for ip in parsed_ips:
        if _is_blocked_ip(ip, allow_fake_ip=allow_fake_ip):
            hint = (
                "；如使用代理 Fake-IP 模式可设置 TRIVY_ALLOW_FAKE_IP_DNS=true"
                if isinstance(ip, ipaddress.IPv4Address) and ip in _FAKE_IP_NETWORK
                else ""
            )
            raise ScannerValidationError(
                "repo_url 的 DNS 解析结果包含本机、内网或保留 IP" + hint
            )
    return repo_url


def validate_git_ref(ref: str | None) -> str | None:
    """校验分支/Tag 名，拒绝 Git 参数注入与非法 ref 结构。"""
    if ref is None:
        return None
    if not isinstance(ref, str):
        raise ScannerValidationError("ref 必须是字符串")
    value = ref.strip()
    if not value:
        return None
    if (
        value.startswith("-")
        or ".." in value
        or "@{" in value
        or "\\" in value
        or value.endswith("/")
        or value.endswith(".lock")
        or not _GIT_REF_PATTERN.fullmatch(value)
    ):
        raise ScannerValidationError(f"非法 Git ref：{value!r}")
    return value


def validate_git_credentials(
    git_token: str | None, git_username: str | None
) -> tuple[str | None, str | None]:
    """返回 (token, username)；空白 Token 表示公开仓库并忽略用户名。"""
    if git_token is None or (isinstance(git_token, str) and not git_token.strip()):
        return None, None
    if not isinstance(git_token, str):
        raise ScannerValidationError("git_token 必须是字符串")
    token = git_token.strip()
    if len(token) > 512:
        raise ScannerValidationError("git_token 长度不能超过 512 字符")
    if any(ord(char) < 32 or ord(char) == 127 for char in token):
        raise ScannerValidationError("git_token 不能包含换行或控制字符")

    if git_username is not None and not isinstance(git_username, str):
        raise ScannerValidationError("git_username 必须是字符串")
    username = (git_username or "").strip() or "oauth2"
    if len(username) > 128:
        raise ScannerValidationError("git_username 长度不能超过 128 字符")
    if any(ord(char) < 32 or ord(char) == 127 for char in username):
        raise ScannerValidationError("git_username 不能包含换行或控制字符")
    return token, username


def sanitize_scan_token(raw: str) -> str:
    """仅保留字母、数字、点、下划线与连字符，防下载文件名注入。"""
    if not isinstance(raw, str):
        return ""
    return re.sub(r"[^A-Za-z0-9._-]+", "-", raw).strip("-.")


def derive_default_scan_id(repo_url: str, ref: str | None = None) -> str:
    """由仓库与 ref 生成确定性的可读 scan_id（最长 128 字符）。"""
    path_name = urlsplit(repo_url).path.rstrip("/").rsplit("/", 1)[-1]
    if path_name.lower().endswith(".git"):
        path_name = path_name[:-4]
    repo_name = sanitize_scan_token(path_name) or "repo"
    ref_token = sanitize_scan_token(ref or "")
    digest = hashlib.sha256(
        f"{repo_url}\0{ref or ''}".encode("utf-8")
    ).hexdigest()[:12]
    prefix = f"{repo_name}-{ref_token}" if ref_token else repo_name
    prefix = prefix[: 128 - len(digest) - 1].rstrip("-.") or "repo"
    return f"{prefix}-{digest}"


def resolve_scan_report_dir() -> Path:
    """返回 API/Worker 共享的 Trivy 报告目录并确保存在。"""
    base = Path(
        os.getenv("UPLOAD_TMP_DIR", str(_BACKEND_DIR / "tmp" / "uploads"))
    ).resolve()
    report_dir = base / "trivy_scans"
    report_dir.mkdir(parents=True, exist_ok=True)
    return report_dir


def resolve_scan_report_path(task_id: str) -> Path:
    """严格按 task_id 定位报告，阻止路径穿越。"""
    if not isinstance(task_id, str) or not _TASK_ID_PATTERN.fullmatch(task_id):
        raise ScannerValidationError("task_id 仅允许 6-64 位字母、数字、下划线或连字符")
    base_dir = resolve_scan_report_dir().resolve()
    candidate = (base_dir / f"{task_id}.json").resolve()
    if not candidate.is_relative_to(base_dir):
        raise ScannerValidationError("报告路径越界")
    return candidate


def check_scanner_binaries() -> tuple[str, str]:
    """返回 git/trivy 可执行文件路径；缺失时给出容器化运行提示。"""
    git_bin = shutil.which("git")
    trivy_bin = shutil.which("trivy")
    missing = [name for name, path in (("git", git_bin), ("trivy", trivy_bin)) if not path]
    if missing:
        raise ScannerUnavailableError(
            "扫描环境缺少必要命令："
            + ", ".join(missing)
            + "；请通过 Docker Compose 启动后端与 celery-worker（镜像已内置 Git/Trivy）"
        )
    return str(git_bin), str(trivy_bin)


def scan_credential_key(task_id: str) -> str:
    return f"sbom:trivy-scan:{task_id}:cred"


def store_scan_credential(
    task_id: str, *, username: str, token: str
) -> None:
    """凭据仅经短 TTL Redis 通道传递，绝不进入 Celery 参数。"""
    value = json.dumps({"username": username, "token": token}, ensure_ascii=False)
    get_redis().setex(scan_credential_key(task_id), SCAN_CRED_TTL_SECONDS, value)


def pop_scan_credential(task_id: str) -> tuple[str, str] | None:
    """优先 GETDEL 原子消费；测试替身不支持时回退 get + delete。"""
    client = get_redis()
    key = scan_credential_key(task_id)
    getdel = getattr(client, "getdel", None)
    if callable(getdel):
        raw = getdel(key)
    else:
        raw = client.get(key)
        if raw is not None:
            client.delete(key)
    if raw is None:
        return None
    try:
        data = json.loads(raw)
    except (TypeError, ValueError):
        return None
    if not isinstance(data, dict):
        return None
    username, token = data.get("username"), data.get("token")
    if not isinstance(username, str) or not isinstance(token, str) or not token:
        return None
    return username, token


def delete_scan_credential(task_id: str) -> None:
    get_redis().delete(scan_credential_key(task_id))


def _redact_git_token(text: str, git_token: str | None) -> str:
    if not git_token:
        return text
    redacted = text
    for secret in {quote(git_token, safe=""), git_token}:
        if secret:
            redacted = redacted.replace(secret, "***REDACTED***")
    return redacted


def _process_error(
    prefix: str,
    completed: subprocess.CompletedProcess[str],
    *,
    git_token: str | None = None,
) -> ScannerExecutionError:
    raw_detail = (completed.stderr or completed.stdout or "无错误输出").strip()
    auth_failure = any(
        marker in raw_detail.lower()
        for marker in (
            "could not read username",
            "authentication failed",
            "access denied",
            "401",
            "403",
        )
    )
    hint = (
        "（若为私有 GitLab/GitHub 仓库，请填写具备 read_repository 权限的 Access Token）"
        if auth_failure
        else ""
    )
    detail = _redact_git_token(raw_detail, git_token)
    return ScannerExecutionError(
        f"{prefix}（exit={completed.returncode}）：{detail[-1200:]}{hint}"
    )


def clone_repo(
    repo_url: str,
    dest_dir: str | Path,
    *,
    ref: str | None = None,
    git_bin: str = "git",
    timeout_seconds: int | None = None,
    git_username: str | None = None,
    git_token: str | None = None,
) -> None:
    """浅克隆仓库；私有凭据只经 askpass 环境变量注入且用完即删。"""
    timeout = timeout_seconds or _positive_timeout("TRIVY_CLONE_TIMEOUT_SECONDS", 120)
    auth_context = (
        tempfile.TemporaryDirectory(prefix="trivy-askpass-")
        if git_token
        else nullcontext()
    )
    with auth_context as auth_dir:
        command = [
            git_bin,
            "-c",
            "core.hooksPath=/dev/null",
            "-c",
            "protocol.file.allow=never",
        ]
        env = os.environ.copy()
        env["GIT_TERMINAL_PROMPT"] = "0"
        if git_token:
            askpass_path = Path(auth_dir) / "askpass.sh"
            askpass_path.write_text(
                "#!/bin/sh\n"
                "case \"$1\" in\n"
                "  *Username*|*username*) printf '%s\\n' \"$SBOM_GIT_USERNAME\" ;;\n"
                "  *) printf '%s\\n' \"$SBOM_GIT_TOKEN\" ;;\n"
                "esac\n",
                encoding="utf-8",
            )
            askpass_path.chmod(0o700)
            command.extend(
                ["-c", "credential.helper=", "-c", f"core.askPass={askpass_path}"]
            )
            env["GIT_ASKPASS"] = str(askpass_path)
            env["SBOM_GIT_USERNAME"] = git_username or "oauth2"
            env["SBOM_GIT_TOKEN"] = git_token
        command.extend(["clone", "--depth", "1", "--single-branch"])
        if ref:
            command.extend(["--branch", ref])
        command.extend(["--", repo_url, str(dest_dir)])
        try:
            completed = subprocess.run(
                command,
                shell=False,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=timeout,
                env=env,
                check=False,
            )
        except subprocess.TimeoutExpired as exc:
            raise ScannerExecutionError(f"Git 克隆超时（>{timeout}s）") from exc
        except OSError as exc:
            detail = _redact_git_token(str(exc), git_token)
            raise ScannerExecutionError(f"Git 克隆无法启动：{detail}") from exc
        if completed.returncode != 0:
            raise _process_error("Git 克隆失败", completed, git_token=git_token)


def run_trivy_fs(
    target_dir: str | Path,
    output_path: str | Path,
    *,
    trivy_bin: str = "trivy",
    timeout_seconds: int | None = None,
) -> int:
    """执行 Trivy fs，校验并原子发布 JSON 报告，返回报告字节数。"""
    timeout = timeout_seconds or _positive_timeout("TRIVY_SCAN_TIMEOUT_SECONDS", 300)
    final_output = Path(output_path)
    final_output.parent.mkdir(parents=True, exist_ok=True)
    tmp_output = final_output.with_name(final_output.name + ".tmp")
    command = [
        trivy_bin,
        "fs",
        "--scanners",
        "vuln",
        "--list-all-pkgs",
        "--include-dev-deps",
        "--format",
        "json",
        "--output",
        str(tmp_output),
    ]
    if _env_truthy("TRIVY_OFFLINE_SCAN"):
        command.extend(["--skip-db-update", "--offline-scan"])
    elif _env_truthy("TRIVY_SKIP_DB_UPDATE"):
        command.append("--skip-db-update")
    cache_dir = os.getenv("TRIVY_CACHE_DIR", "").strip()
    if cache_dir:
        command.extend(["--cache-dir", cache_dir])
    command.extend(["--", str(target_dir)])

    try:
        completed = subprocess.run(
            command,
            shell=False,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            check=False,
        )
        if completed.returncode != 0:
            raise _process_error("Trivy 扫描失败", completed)
        if not tmp_output.is_file() or tmp_output.stat().st_size == 0:
            raise ScannerExecutionError("Trivy 未生成非空 JSON 报告")
        try:
            with tmp_output.open("r", encoding="utf-8") as fp:
                report = json.load(fp)
        except (json.JSONDecodeError, UnicodeDecodeError) as exc:
            raise ScannerExecutionError(f"Trivy 报告不是合法 UTF-8 JSON：{exc}") from exc
        if not isinstance(report, dict) or not report:
            raise ScannerExecutionError("Trivy 报告必须是非空 JSON 对象")
        tmp_output.replace(final_output)
        return final_output.stat().st_size
    except subprocess.TimeoutExpired as exc:
        tmp_output.unlink(missing_ok=True)
        raise ScannerExecutionError(f"Trivy 扫描超时（>{timeout}s）") from exc
    except OSError as exc:
        tmp_output.unlink(missing_ok=True)
        raise ScannerExecutionError(f"Trivy 扫描或报告写入失败：{exc}") from exc
    except BaseException:
        tmp_output.unlink(missing_ok=True)
        raise


def inspect_trivy_report_counts(report_path: Path) -> dict[str, Any]:
    """不依赖漏洞非空，统计 Target、Package、原始漏洞与严重级别。"""
    try:
        with Path(report_path).open("r", encoding="utf-8") as fp:
            report = json.load(fp)
    except (OSError, json.JSONDecodeError, UnicodeDecodeError) as exc:
        raise ScannerExecutionError(f"Trivy 报告读取失败：{exc}") from exc
    if not isinstance(report, dict):
        raise ScannerExecutionError("Trivy 报告顶层必须是 JSON 对象")
    results = report.get("Results")
    if results is None:
        results = []
    if not isinstance(results, list):
        raise ScannerExecutionError("Trivy 报告 Results 必须是数组")

    target_count = package_count = raw_count = 0
    severity_counts: dict[str, int] = {}
    for result in results:
        if not isinstance(result, dict):
            continue
        target_count += 1
        packages = result.get("Packages") or []
        if isinstance(packages, list):
            package_count += len(packages)
        vulnerabilities = result.get("Vulnerabilities") or []
        if not isinstance(vulnerabilities, list):
            continue
        raw_count += len(vulnerabilities)
        for vuln in vulnerabilities:
            if not isinstance(vuln, dict):
                continue
            severity = vuln.get("Severity")
            key = severity.upper() if isinstance(severity, str) and severity else "UNKNOWN"
            severity_counts[key] = severity_counts.get(key, 0) + 1
    return {
        "target_count": target_count,
        "package_count": package_count,
        "raw_count": raw_count,
        "severity_counts": dict(sorted(severity_counts.items())),
    }


def scan_stale_threshold_seconds() -> int:
    return _positive_timeout("TRIVY_SCAN_STALE_SECONDS", 300)


def scan_progress_key(task_id: str) -> str:
    return f"sbom:trivy-scan:{task_id}:progress"


def write_scan_progress(
    task_id: str,
    *,
    tenant_id: str,
    repo_url: str,
    scan_id: str,
    status: str,
    stage: str,
    percent: int,
    ref: str | None = None,
    auto_ingest: bool = True,
    sync_registry: bool = True,
    report_ready: bool = False,
    report_filename: str | None = None,
    report_size_bytes: int | None = None,
    vuln_summary: dict[str, Any] | None = None,
    error: str | None = None,
    only_if_absent: bool = False,
) -> dict[str, Any]:
    """写入扫描进度（TTL 86400）；NX 模式避免覆盖 Worker 新进度。"""
    payload: dict[str, Any] = {
        "task_id": task_id,
        "tenant_id": tenant_id,
        "repo_url": repo_url,
        "ref": ref,
        "scan_id": scan_id,
        "auto_ingest": bool(auto_ingest),
        "sync_registry": bool(sync_registry),
        "status": status,
        "stage": stage,
        "stage_label": SCAN_STAGE_LABELS.get(stage, stage),
        "percent": max(0, min(100, int(percent))),
        "report_ready": bool(report_ready),
        "report_filename": report_filename,
        "report_size_bytes": report_size_bytes,
        "vuln_summary": vuln_summary,
        "error": error,
        "updated_at": utc_now_iso(),
    }
    value = json.dumps(payload, ensure_ascii=False)
    client = get_redis()
    if only_if_absent:
        client.set(
            scan_progress_key(task_id), value, ex=SCAN_PROGRESS_TTL_SECONDS, nx=True
        )
    else:
        client.setex(scan_progress_key(task_id), SCAN_PROGRESS_TTL_SECONDS, value)
    return payload


def read_scan_progress(task_id: str) -> dict[str, Any] | None:
    """读取进度；不存在、过期或 JSON 损坏时统一返回 None。"""
    raw = get_redis().get(scan_progress_key(task_id))
    if raw is None:
        return None
    try:
        data = json.loads(raw)
    except (TypeError, ValueError):
        return None
    return data if isinstance(data, dict) else None
