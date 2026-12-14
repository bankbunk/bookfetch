"""Stateless encrypted GitHub Actions runner for ephemeral release delivery."""

from __future__ import annotations

import hashlib
import html as html_mod
import os
import json
import re
import sys
import time
import unicodedata
import urllib.parse
from typing import Any

import requests as std_req
from curl_cffi import requests as cffi_req

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from crypto_util import decrypt_payload, encrypt_bytes, log_error, mask_url, mask_value

MAX_BYTES = 160 * 1024 * 1024
MIN_FILE_BYTES = 8 * 1024
IMPERSONATE_PROFILES = ("chrome131", "chrome124")


def _solve_pow(page_html: str) -> tuple[str, str] | None:
    """Solve OpenResty SHA-1 browser-check PoW challenge."""
    m_arr = re.search(r"const\s+a0_0x[0-9a-f]+\s*=\s*(\[[^\]]+\])", page_html)
    if not m_arr:
        return None
    items = re.findall(r"'([^']*)'|\"([^\"]*)\"", m_arr.group(1))
    strs = [a or b for a, b in items]
    seed = next((s for s in strs if re.fullmatch(r"[0-9A-Fa-f]{40}", s)), None)
    if not seed:
        return None
    m_cond = re.search(
        r"s\[n1\]\s*===\s*(0x[0-9a-fA-F]+|\d+)\s*\)\s*&&\s*\(\s*s\[n1\s*\+\s*0x1\]\s*===\s*(0x[0-9a-fA-F]+|\d+)",
        page_html,
    )
    b0 = int(m_cond.group(1), 0) if m_cond else 0xB0
    b1 = int(m_cond.group(2), 0) if m_cond else 0x0B
    n1 = int(seed[0], 16)
    t0 = time.perf_counter()
    i = 0
    while i < 5_000_000:
        digest = hashlib.sha1(f"{seed}{i}".encode("ascii")).digest()
        if digest[n1] == b0 and digest[n1 + 1] == b1:
            return f"{seed}{i}", f"{time.perf_counter() - t0:.3f}"
        i += 1
    return None


def _new_session(profile: str = "chrome131") -> cffi_req.Session:
    return cffi_req.Session(impersonate=profile)


def _get_with_pow(sess: cffi_req.Session, url: str, domain: str, headers: dict[str, str] | None = None, timeout: float = 18.0):
    resp = sess.get(url, headers=headers, timeout=timeout)
    if resp.status_code == 503 and "Checking your browser" in resp.text:
        solved = _solve_pow(resp.text)
        if solved:
            tok, tm = solved
            sess.cookies.set("c_token", tok, domain=domain, path="/")
            sess.cookies.set("c_time", tm, domain=domain, path="/")
            resp = sess.get(url, headers=headers, timeout=timeout)
    return resp


_RUNNER_STOPWORDS = frozenset({
    "the", "a", "an", "of", "in", "on", "at", "to", "for", "and", "or", "by",
    "with", "from", "into", "as", "is", "are", "was", "were", "be", "about",
    "le", "la", "les", "de", "du", "des", "et", "der", "die", "das", "und", "von",
    "در", "از", "به", "با", "بر", "و", "که", "را", "یک", "این", "آن", "های",
    "فی", "من", "عن", "علی", "الی", "ال",
})


def _norm_basic(s: str) -> str:
    s = unicodedata.normalize("NFKD", str(s or "")).lower()
    s = "".join(ch for ch in s if not unicodedata.combining(ch))
    s = s.replace("ي", "ی").replace("ك", "ک").replace("ة", "ه").replace("أ", "ا").replace("إ", "ا").replace("آ", "ا")
    s = re.sub(r"[^\w\s]", " ", s, flags=re.UNICODE)
    return " ".join(s.split())


def _is_valid_search_html(html_text: str) -> bool:
    if not html_text:
        return False
    low = html_text[:12000].lower()
    if "checking your browser" in low or "attention required! | cloudflare" in low:
        return False
    if "<z-bookcard" in html_text or "searchform" in low or "resitembox" in low:
        return True
    return len(html_text) > 15000 and ("search" in low or "book" in low)


def _is_echo_spam_card(title: str, author: str, publisher: str = "") -> bool:
    t_n = _norm_basic(title)
    a_n = _norm_basic(author)
    if not t_n or not a_n or t_n != a_n:
        return False
    p_n = _norm_basic(publisher)
    return len(t_n.split()) >= 2 or (bool(p_n) and p_n == t_n and len(t_n) >= 6)


def _rank_runner_cards(
    cards: list[dict[str, Any]],
    pref_exts: list[str],
    expected_title: str = "",
    expected_surnames: list[str] | None = None,
    expected_isbn: str = "",
) -> list[dict[str, Any]]:
    exp_t = _norm_basic(expected_title)
    req_toks = {t for t in exp_t.split() if len(t) >= 2 and t not in _RUNNER_STOPWORDS}
    exp_sns = [_norm_basic(sn) for sn in (expected_surnames or []) if len(_norm_basic(sn)) >= 2]
    exp_isbn = re.sub(r"[-\s]", "", str(expected_isbn or ""))
    t_low = str(expected_title or "").lower()
    allow_review = any(w in t_low for w in ("review", "summary", "guide", "companion", "commentary", "نقد", "شرح"))

    scored: list[tuple[float, dict[str, Any]]] = []
    for c in cards:
        title = str(c.get("title") or "")
        author = str(c.get("author") or "")
        pub = str(c.get("publisher") or "")
        ext = str(c.get("extension") or "").lower()
        if not c.get("download") or _is_echo_spam_card(title, author, pub):
            continue

        ext_rank = 20 - pref_exts.index(ext) * 8 if ext in pref_exts else (12 if ext == "pdf" else (7 if ext == "epub" else 2))

        if not req_toks and not exp_isbn:
            scored.append((float(ext_rank), c))
            continue

        c_isbn = re.sub(r"[-\s]", "", str(c.get("isbn") or ""))
        if exp_isbn and c_isbn and exp_isbn == c_isbn:
            scored.append((100.0 + ext_rank, c))
            continue

        c_low = title.lower()
        if not allow_review:
            if re.match(r"^(?:book\s+review|review\s+of|summary\s+of|study\s+guide|cliffsnotes|sparknotes)\b", c_low):
                continue
            if "book review:" in c_low or "(book review)" in c_low:
                continue

        cand_toks = {t for t in _norm_basic(title).split() if len(t) >= 2 and t not in _RUNNER_STOPWORDS}
        if not req_toks or not cand_toks:
            continue
        overlap = len(req_toks & cand_toks) / max(1, len(req_toks))
        if overlap < 0.55:
            continue
        if exp_sns:
            norm_auth = _norm_basic(author + " " + title)
            if norm_auth and not any(re.search(rf"\b{re.escape(sn)}\b", norm_auth) for sn in exp_sns):
                continue

        scored.append((overlap * 70.0 + ext_rank, c))

    scored.sort(key=lambda x: x[0], reverse=True)
    return [c for _sc, c in scored]


def _parse_cards(page_html: str, domain: str) -> list[dict[str, Any]]:
    cards: list[dict[str, Any]] = []
    for m in re.finditer(r"<z-bookcard\b([^>]*)>([\s\S]*?)</z-bookcard>", page_html):
        attr_str, inner = m.group(1), m.group(2)
        attrs = dict(re.findall(r'([a-zA-Z0-9_-]+)="([^"]*)"', attr_str))
        if attrs.get("deleted") == "1":
            continue
        m_title = re.search(r'slot="title"[^>]*>([\s\S]*?)</div>', inner)
        m_author = re.search(r'slot="author"[^>]*>([\s\S]*?)</div>', inner)
        title = html_mod.unescape(re.sub(r"<[^>]+>", "", m_title.group(1)).strip()) if m_title else ""
        author = html_mod.unescape(re.sub(r"<[^>]+>", "", m_author.group(1)).strip()) if m_author else ""
        pub = html_mod.unescape(attrs.get("publisher", ""))
        if _is_echo_spam_card(title, author, pub):
            continue
        dl_path = attrs.get("download", "").strip()
        href = attrs.get("href", "").strip()
        mask_value(title)
        mask_value(author)
        mask_value(dl_path)
        mask_value(href)
        cards.append({
            "id": attrs.get("id", ""),
            "domain": domain,
            "title": title,
            "author": author,
            "year": attrs.get("year", ""),
            "language": attrs.get("language", ""),
            "extension": attrs.get("extension", "").lower(),
            "filesize": attrs.get("filesize", ""),
            "isbn": attrs.get("isbn", ""),
            "publisher": pub,
            "rating": attrs.get("rating", ""),
            "quality": attrs.get("quality", ""),
            "href": href,
            "download": dl_path,
        })
    return cards


def _build_search_url(domain: str, job: dict[str, Any]) -> str:
    query = str(job.get("query") or "").strip()
    q_enc = urllib.parse.quote(query)
    params: list[tuple[str, str]] = []
    for lang in job.get("languages") or []:
        if lang:
            params.append(("languages[]", str(lang).strip().lower()))
    for ext in job.get("extensions") or []:
        if ext:
            params.append(("extensions[]", str(ext).strip().lower()))
    if job.get("year_from"):
        params.append(("yearFrom", str(job["year_from"]).strip()))
    if job.get("year_to"):
        params.append(("yearTo", str(job["year_to"]).strip()))
    if job.get("exact"):
        params.append(("e", "1"))
    page = int(job.get("page") or 1)
    if page > 1:
        params.append(("page", str(page)))
    qs = urllib.parse.urlencode(params)
    return f"https://{domain}/s/{q_enc}" + (f"?{qs}" if qs else "")


def _is_limit_response(status: int, loc: str, body: str) -> bool:
    if status == 429:
        return True
    low_loc = (loc or "").lower()
    if "/limit" in low_loc or "daily-limit" in low_loc:
        return True
    low_body = (body or "")[:6000].lower()
    if any(k in low_body for k in ("daily limit", "downloads limit", "limit reached", "sign in to download", "login?redirecturl")):
        return True
    return False


def _validate_binary(content: bytes, expected_ext: str = "") -> tuple[bool, str, str]:
    if not content or len(content) < MIN_FILE_BYTES:
        return False, "", f"too_small ({len(content)} bytes)"
    if len(content) > MAX_BYTES:
        return False, "", "exceeds_size_cap"
    head = content[:16]
    if head.startswith(b"%PDF-"):
        return True, "pdf", "ok"
    if head[:4] == b"PK\x03\x04":
        return True, "epub" if expected_ext in ("", "epub") else expected_ext, "ok"
    if expected_ext in ("mobi", "azw3", "fb2", "djvu", "txt", "doc", "docx", "rtf"):
        low = content[:512].lstrip().lower()
        if low.startswith((b"<!doctype", b"<html", b"<head")):
            return False, "", "html_not_book"
        return True, expected_ext, "ok"
    return False, "", "unknown_magic"


def _search_across_mirrors(mirrors: list[str], job: dict[str, Any]) -> tuple[list[dict[str, Any]], str, cffi_req.Session | None, dict[str, str]]:
    errors: dict[str, str] = {}
    for dom in mirrors:
        dom = str(dom).strip().lower()
        if not dom:
            continue
        for prof in IMPERSONATE_PROFILES:
            sess = _new_session(prof)
            url = _build_search_url(dom, job)
            mask_url(url)
            try:
                resp = _get_with_pow(sess, url, dom, timeout=18.0)
                if resp.status_code == 200 and _is_valid_search_html(resp.text):
                    cards = _parse_cards(resp.text, dom)
                    return cards, dom, sess, errors
                if resp.status_code == 200:
                    errors[f"{dom}:{prof}"] = "invalid_search_html"
                    continue
                errors[f"{dom}:{prof}"] = f"HTTP {resp.status_code}"
                if resp.status_code in (403, 513, 517):
                    continue
            except Exception as exc:
                errors[f"{dom}:{prof}"] = f"{type(exc).__name__}"
    return [], "", None, errors


def _download_from_session(
    sess: cffi_req.Session | None,
    domain: str,
    dl_path: str,
    href: str = "",
    expected_ext: str = "",
) -> tuple[bytes | None, dict[str, Any]]:
    mask_value(dl_path)
    mask_value(href)
    s = sess or _new_session("chrome131")
    base = f"https://{domain}"
    # Warm PoW cookie on session if fresh
    if not s.cookies.get("c_token"):
        try:
            _get_with_pow(s, f"{base}{href}" if href else base, domain, timeout=15.0)
        except Exception:
            pass

    hdrs = {"Referer": f"{base}{href}" if href else base}
    dl_url = dl_path if dl_path.startswith("http") else f"{base}{dl_path}"
    mask_url(dl_url)

    r1 = s.get(dl_url, headers=hdrs, allow_redirects=False, timeout=20.0)
    if r1.status_code == 503 and "Checking your browser" in r1.text:
        solved = _solve_pow(r1.text)
        if solved:
            tok, tm = solved
            s.cookies.set("c_token", tok, domain=domain, path="/")
            s.cookies.set("c_time", tm, domain=domain, path="/")
            r1 = s.get(dl_url, headers=hdrs, allow_redirects=False, timeout=20.0)

    raw_loc = r1.headers.get("location", "")
    loc = urllib.parse.urljoin(dl_url, raw_loc) if raw_loc else ""
    if loc:
        mask_url(loc)
    if _is_limit_response(r1.status_code, loc, r1.text if not loc else ""):
        return None, {"status": "rate_limited", "http_status": r1.status_code}

    if r1.status_code in (301, 302, 303, 307, 308) and loc:
        r2 = s.get(loc, allow_redirects=True, timeout=90.0)
        if _is_limit_response(r2.status_code, r2.url, "" if r2.content[:4] in (b"%PDF", b"PK\x03\x04") else r2.text[:2000]):
            return None, {"status": "rate_limited", "http_status": r2.status_code}
        if r2.status_code != 200:
            return None, {"status": "download_failed", "http_status": r2.status_code}
        ok, actual_ext, reason = _validate_binary(r2.content, expected_ext)
        if not ok:
            return None, {"status": "invalid_binary", "reason": reason}
        return r2.content, {
            "status": "ok",
            "actual_ext": actual_ext,
            "size_bytes": len(r2.content),
            "content_type": r2.headers.get("content-type", ""),
            "content_disposition": r2.headers.get("content-disposition", ""),
        }

    # Direct 200 binary stream (if mirror serves without redirect)
    if r1.status_code == 200:
        ok, actual_ext, reason = _validate_binary(r1.content, expected_ext)
        if ok:
            return r1.content, {
                "status": "ok",
                "actual_ext": actual_ext,
                "size_bytes": len(r1.content),
                "content_type": r1.headers.get("content-type", ""),
                "content_disposition": r1.headers.get("content-disposition", ""),
            }
        return None, {"status": "invalid_binary", "reason": reason}

    return None, {"status": "download_failed", "http_status": r1.status_code}


def _gh_headers(token: str, extra: dict[str, str] | None = None) -> dict[str, str]:
    h = {
        "Authorization": f"Bearer {token.strip()}",
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
        "User-Agent": "runner/1.0",
    }
    if extra:
        h.update(extra)
    return h


def _upload_draft_release(
    repo: str,
    gh_token: str,
    job_id: str,
    secret: str,
    meta_obj: dict[str, Any],
    artifact_bytes: bytes | None,
) -> None:
    tag = f"r-{job_id}"
    rel_resp = std_req.post(
        f"https://api.github.com/repos/{repo}/releases",
        headers=_gh_headers(gh_token),
        json={
            "tag_name": tag,
            "name": tag,
            "body": "",
            "draft": True,
            "prerelease": False,
        },
        timeout=25,
    )
    rel_resp.raise_for_status()
    rel = rel_resp.json()
    rel_id = rel["id"]
    up_base = str(rel.get("upload_url") or "").split("{", 1)[0]
    if not up_base:
        up_base = f"https://uploads.github.com/repos/{repo}/releases/{rel_id}/assets"

    try:
        meta_enc = encrypt_bytes(json.dumps(meta_obj, ensure_ascii=False).encode("utf-8"), secret)
        r_meta = std_req.post(
            f"{up_base}?name=meta.bin",
            headers=_gh_headers(gh_token, {"Content-Type": "application/octet-stream"}),
            data=meta_enc,
            timeout=30,
        )
        r_meta.raise_for_status()

        if artifact_bytes is not None:
            art_enc = encrypt_bytes(artifact_bytes, secret)
            r_art = std_req.post(
                f"{up_base}?name=artifact.bin",
                headers=_gh_headers(gh_token, {"Content-Type": "application/octet-stream"}),
                data=art_enc,
                timeout=180,
            )
            r_art.raise_for_status()
    except Exception:
        # Clean up partial draft release on upload failure
        try:
            std_req.delete(f"https://api.github.com/repos/{repo}/releases/{rel_id}", headers=_gh_headers(gh_token), timeout=15)
        except Exception:
            pass
        raise


def main() -> int:
    job_id = os.environ.get("JOB_ID", "").strip()
    enc = os.environ.get("ENC_PAYLOAD", "").strip()
    secret = os.environ.get("PAYLOAD_SECRET", "").strip()
    gh_token = os.environ.get("GH_TOKEN", "").strip()
    repo = os.environ.get("GITHUB_REPOSITORY", "").strip()

    mask_value(secret)
    mask_value(gh_token)

    if not (job_id and enc and secret and gh_token and repo):
        log_error("Missing required runtime environment")
        return 1

    try:
        job = decrypt_payload(enc, secret)
    except Exception:
        log_error("Payload decryption failed")
        return 1

    # Mask all potentially sensitive payload fields immediately
    for k in ("query", "title", "author", "isbn", "dl_path", "href", "fallback_query", "expected_title", "expected_isbn"):
        if job.get(k):
            mask_value(str(job[k]))
    for sn in job.get("expected_surnames") or []:
        mask_value(str(sn))
    for m in job.get("mirrors") or []:
        mask_value(str(m))
    for cand in job.get("candidates") or []:
        if isinstance(cand, dict):
            for ck in ("domain", "dl_path", "href", "title", "author"):
                if cand.get(ck):
                    mask_value(str(cand[ck]))

    mode = str(job.get("mode") or "search").strip().lower()
    mirrors = [str(m).strip() for m in (job.get("mirrors") or []) if str(m).strip()]
    if not mirrors:
        log_error("No mirrors provided in payload")
        return 1

    out_meta: dict[str, Any] = {"job_id": job_id, "mode": mode, "status": "error"}
    artifact_bytes: bytes | None = None

    try:
        if mode == "search":
            cards, used_dom, _sess, errs = _search_across_mirrors(mirrors, job)
            out_meta.update({
                "status": "ok" if used_dom else "search_failed",
                "domain": used_dom,
                "results": cards,
                "errors": errs if not used_dom else {},
            })

        elif mode == "download":
            # Supports single target, ordered candidate list, and cross-mirror fallback search
            candidates = job.get("candidates") or []
            if not candidates and job.get("dl_path"):
                candidates = [{
                    "domain": job.get("domain") or mirrors[0],
                    "dl_path": job["dl_path"],
                    "href": job.get("href", ""),
                    "extension": job.get("extension", ""),
                }]
            dl_errors: list[dict[str, Any]] = []
            rate_limited = False
            for cand in candidates[:4]:
                dom = str(cand.get("domain") or mirrors[0]).strip()
                dl_path = str(cand.get("dl_path") or "").strip()
                href = str(cand.get("href") or "").strip()
                ext = str(cand.get("extension") or "").lower()
                if not dl_path:
                    continue
                for _attempt in range(2):
                    try:
                        data, dl_info = _download_from_session(None, dom, dl_path, href=href, expected_ext=ext)
                        if data is not None:
                            artifact_bytes = data
                            out_meta.update({"status": "ok", "domain": dom, "chosen": cand, "download_info": dl_info})
                            break
                        dl_errors.append({"domain": dom, **dl_info})
                        if dl_info.get("status") == "rate_limited":
                            rate_limited = True
                            break
                    except Exception as exc:
                        dl_errors.append({"domain": dom, "status": "exception", "error": type(exc).__name__})
                if artifact_bytes is not None or rate_limited:
                    break

            # Cross-mirror fallback if direct candidate mirror failed on this runner IP
            if artifact_bytes is None and not rate_limited and job.get("fallback_query"):
                fb_job = {
                    "query": job["fallback_query"],
                    "languages": job.get("languages") or [],
                    "extensions": job.get("extensions") or [],
                    "year_from": job.get("year_from") or "",
                    "year_to": job.get("year_to") or "",
                }
                tried_doms = {str(c.get("domain") or "").strip().lower() for c in candidates}
                fb_mirrors = [m for m in mirrors if m.lower() not in tried_doms] or mirrors
                cards, used_dom, sess, errs = _search_across_mirrors(fb_mirrors, fb_job)
                if used_dom and cards:
                    pref_exts = [e.lower() for e in (job.get("extensions") or []) if e]
                    ordered = _rank_runner_cards(
                        cards,
                        pref_exts,
                        expected_title=str(job.get("expected_title") or ""),
                        expected_surnames=job.get("expected_surnames") or [],
                        expected_isbn=str(job.get("expected_isbn") or ""),
                    )
                    for cand in ordered[:3]:
                        dl_path = cand.get("download", "")
                        if not dl_path:
                            continue
                        try:
                            data, dl_info = _download_from_session(
                                sess, used_dom, dl_path, href=cand.get("href", ""), expected_ext=cand.get("extension", "")
                            )
                            if data is not None:
                                artifact_bytes = data
                                out_meta.update({"status": "ok", "domain": used_dom, "chosen": cand, "download_info": dl_info})
                                break
                            dl_errors.append({"domain": used_dom, **dl_info})
                            if dl_info.get("status") == "rate_limited":
                                rate_limited = True
                                break
                        except Exception as exc:
                            dl_errors.append({"domain": used_dom, "status": "exception", "error": type(exc).__name__})
                elif errs:
                    dl_errors.append({"fallback_search_errors": errs})

            if rate_limited and artifact_bytes is None:
                out_meta["status"] = "rate_limited"
            elif artifact_bytes is None:
                out_meta["status"] = "download_failed"
            out_meta["errors"] = dl_errors

        elif mode == "search_and_download":
            cards, used_dom, sess, errs = _search_across_mirrors(mirrors, job)
            out_meta["results"] = cards[:20]
            out_meta["domain"] = used_dom
            if not used_dom:
                out_meta["status"] = "search_failed"
                out_meta["errors"] = errs
            elif not cards:
                out_meta["status"] = "not_found"
            else:
                pref_exts = [e.lower() for e in (job.get("extensions") or []) if e]
                ordered = _rank_runner_cards(
                    cards,
                    pref_exts,
                    expected_title=str(job.get("expected_title") or job.get("title") or ""),
                    expected_surnames=job.get("expected_surnames") or [],
                    expected_isbn=str(job.get("expected_isbn") or job.get("isbn") or ""),
                )
                dl_errors = []
                for cand in ordered[:3]:
                    dl_path = cand.get("download", "")
                    if not dl_path:
                        continue
                    try:
                        data, dl_info = _download_from_session(
                            sess, used_dom, dl_path, href=cand.get("href", ""), expected_ext=cand.get("extension", "")
                        )
                        if data is not None:
                            artifact_bytes = data
                            out_meta.update({"status": "ok", "chosen": cand, "download_info": dl_info})
                            break
                        dl_errors.append(dl_info)
                        if dl_info.get("status") == "rate_limited":
                            out_meta["status"] = "rate_limited"
                            break
                    except Exception as exc:
                        dl_errors.append({"status": "exception", "error": type(exc).__name__})
                if artifact_bytes is None and out_meta["status"] not in ("rate_limited", "search_failed", "not_found"):
                    out_meta["status"] = "not_found" if not ordered else "download_failed"
                out_meta["errors"] = dl_errors
        else:
            out_meta["status"] = "invalid_mode"

        _upload_draft_release(repo, gh_token, job_id, secret, out_meta, artifact_bytes)
        return 0
    except Exception as exc:
        log_error(f"Runner failed: {type(exc).__name__}")
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
