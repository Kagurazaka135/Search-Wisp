# -*- coding: utf-8 -*-
"""
Search-Wisp — 零依赖 LLM 搜索精灵。
纯标准库，一个 py 走完，urllib 直连 DeepSeek API。
"""

import os, sys, json, re
from datetime import datetime, timezone, timedelta
from html.parser import HTMLParser
from urllib.request import Request, urlopen
from urllib.parse import urlencode

# ─── 配置 ─────────────────────────────────────────────────────────
MODEL_HEAVY = "deepseek-v4-pro"
MODEL_LIGHT = "deepseek-v4-flash"
MAX_RESULTS  = 10
MAX_CONTENT  = 5000
LOG_DIR      = "search_logs"
DS_BASE      = "https://api.deepseek.com/v1/chat/completions"
UA           = "Mozilla/5.0 (Windows NT 10.0; Win64; x64)"

SERPER_KEY  = os.environ.get("SERPER_API_KEY", "")
SEARXNG_URL = os.environ.get("SEARXNG_BASE_URL", "")


# ═══════════════ HTTP 小助手 (urllib) ═══════════════

def _get(url, timeout=15):
    req = Request(url, headers={"User-Agent": UA})
    with urlopen(req, timeout=timeout) as r:
        return r.status, r.read()

def _post_json(url, data, headers=None, timeout=15):
    body = json.dumps(data).encode()
    h = {"Content-Type": "application/json", "User-Agent": UA}
    if headers: h.update(headers)
    with urlopen(Request(url, data=body, headers=h, method="POST"), timeout=timeout) as r:
        return r.status, r.read()

def _get_text(url, timeout=10):
    try:
        _, raw = _get(url, timeout)
        return raw.decode("utf-8", errors="replace")
    except Exception:
        return ""


# ═══════════════ API Key ═══════════════

def _find_key():
    key = os.environ.get("DEEPSEEK_API_KEY", "")
    if key: return key
    try:
        d = os.path.dirname(os.path.abspath(__file__))
    except NameError:
        d = os.getcwd()
    dirs = []
    while True:
        dirs.append(d)
        p = os.path.dirname(d)
        if p == d: break
        d = p
    if os.getcwd() not in dirs:
        dirs.insert(0, os.getcwd())
    for d in dirs:
        for fname in (".env", "api_key.txt"):
            fp = os.path.join(d, fname)
            if not os.path.exists(fp): continue
            with open(fp, encoding="utf-8") as f:
                content = f.read().strip()
            if fname == ".env":
                for line in content.split("\n"):
                    if "=" not in line or line.startswith("#"): continue
                    k, v = line.split("=", 1)
                    if k.strip() == "DEEPSEEK_API_KEY":
                        return v.strip().strip('"').strip("'")
            elif content:
                return content
    return ""

KEY = _find_key()
if not KEY:
    raise RuntimeError("[X] 未找到 DEEPSEEK_API_KEY，请在环境变量/上级目录 .env/api_key.txt 中配置")


# ═══════════════ 搜索后端 ═══════════════

class SR:
    __slots__ = ("title","snippet","url")
    def __init__(self, t, s, u): self.title=t; self.snippet=s; self.url=u
    def d(self): return {"title":self.title,"snippet":self.snippet,"url":self.url}


# ── DuckDuckGo (HTML 解析) ──

class _DDG(HTMLParser):
    def __init__(self):
        super().__init__()
        self.r = []; self._c = {}; self._t = None

    def handle_starttag(self, tag, attrs):
        a = dict(attrs); c = a.get("class","")
        if "result__a" in c:
            self._t = "title"; self._c = {"url": a.get("href",""), "title":"", "snippet":""}
        elif "result__snippet" in c:
            self._t = "snippet"

    def handle_data(self, d):
        if self._t in ("title","snippet"): self._c[self._t] += d

    def handle_endtag(self, tag):
        if self._t and tag == "a":
            if self._t == "snippet" and self._c.get("title"):
                self.r.append(SR(self._c["title"].strip(), self._c["snippet"].strip(), self._c["url"]))
                self._c = {}
            self._t = None


def _ddg(query, n):
    code, body = _get(f"https://html.duckduckgo.com/html/?{urlencode({'q':query})}")
    if code != 200: return []
    p = _DDG(); p.feed(body.decode("utf-8","replace"))
    return p.r[:n]

def _h_ddg():
    try:
        c, _ = _get("https://html.duckduckgo.com/html/?q=test", timeout=10)
        return c == 200
    except: return False


# ── Serper ──

def _serper(query, n):
    if not SERPER_KEY: raise RuntimeError("SERPER_API_KEY 未配置")
    _, body = _post_json("https://google.serper.dev/search",
                         {"q":query,"num":n}, {"X-API-KEY":SERPER_KEY})
    return [SR(r["title"],r.get("snippet",""),r["link"])
            for r in json.loads(body).get("organic",[])[:n]]

def _h_serper():
    if not SERPER_KEY: return False
    try:
        c, _ = _post_json("https://google.serper.dev/search", {"q":"test","num":1},
                          {"X-API-KEY":SERPER_KEY}, timeout=10)
        return c == 200
    except: return False


# ── SearXNG ──

def _searxng(query, n):
    if not SEARXNG_URL: raise RuntimeError("SEARXNG_BASE_URL 未配置")
    _, body = _get(f"{SEARXNG_URL}/search?{urlencode({'q':query,'format':'json'})}")
    return [SR(r["title"],r.get("content",""),r["url"])
            for r in json.loads(body).get("results",[])[:n]]

def _h_searxng():
    if not SEARXNG_URL: return False
    try:
        c, _ = _get(f"{SEARXNG_URL}/search?{urlencode({'q':'test','format':'json'})}", timeout=10)
        return c == 200
    except: return False


# ── Bing (HTML 解析，国内可直连) ──

class _BingP(HTMLParser):
    def __init__(self):
        super().__init__()
        self.r = []; self._in_algo = False; self._in_cap = False
        self._cur = {}; self._href = ""

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if tag == "li" and "b_algo" in a.get("class",""):
            self._in_algo = True; self._cur = {"title":"","snippet":"","url":""}
        elif self._in_algo and tag == "h2":
            self._cur["url"] = ""
        elif self._in_algo and tag == "a" and self._cur.get("url","") == "":
            self._cur["url"] = a.get("href","")
        elif self._in_algo and "b_caption" in a.get("class",""):
            self._in_cap = True

    def handle_data(self, d):
        if self._in_algo:
            self._cur["snippet"] += d

    def handle_endtag(self, tag):
        if self._in_algo and tag == "h2":
            self._cur["title"] = self._cur["snippet"].strip()
            self._cur["snippet"] = ""
        elif self._in_algo and self._in_cap and tag == "div":
            self._in_cap = False
        elif self._in_algo and tag == "li":
            self._in_algo = False
            t = self._cur.get("title","")
            s = self._cur.get("snippet","").strip()
            u = self._cur.get("url","")
            if t and u:
                self.r.append(SR(t, s, u))


def _bing(query, n):
    code, body = _get(f"https://cn.bing.com/search?{urlencode({'q':query,'setlang':'zh-cn'})}")
    if code != 200: return []
    p = _BingP(); p.feed(body.decode("utf-8","replace"))
    return p.r[:n]

def _h_bing():
    try:
        c, _ = _get("https://cn.bing.com/search?q=test", timeout=10)
        return c == 200
    except: return False


BACKENDS = [("Bing",_h_bing,_bing), ("DuckDuckGo",_h_ddg,_ddg), ("Serper",_h_serper,_serper), ("SearXNG",_h_searxng,_searxng)]


def search(query, n=MAX_RESULTS):
    import time
    for name, h, f in BACKENDS:
        if not h():
            print(f"  ⚠ {name} 不可用，跳过")
            continue
        for attempt in range(1, 4):
            try:
                r = f(query, n)
                if r: return name, r
                print(f"  ⚠ {name} 无结果")
                break
            except Exception as e:
                print(f"  ⚠ {name} 第{attempt}次挂了 ({e})")
                if attempt < 3:
                    time.sleep(1)
                else:
                    print(f"  → {name} 连续3次失败，跳过")
    raise RuntimeError("[X] 所有搜索后端不可用")


# ── 正文抓取 ──

class _Stripper(HTMLParser):
    def __init__(self):
        super().__init__(); self.t=[]; self._d=0
        self._skip = {"script","style","nav","footer","header","aside"}
    def handle_starttag(self,t,a):
        if t in self._skip: self._d+=1
    def handle_endtag(self,t):
        if t in self._skip and self._d>0: self._d-=1
    def handle_data(self,d):
        if self._d==0 and (s:=d.strip()): self.t.append(s)


def fetch_content(url):
    try:
        html = _get_text(url)
        if not html: return "[X] 抓取失败"
        p = _Stripper(); p.feed(html)
        return "\n".join(p.t)[:MAX_CONTENT]
    except: return "[X] 抓取失败"


# ═══════════════ LLM 调用 (urllib + SSE) ═══════════════

def _strip_thinking(text):
    text = re.sub(r"<think>.*?</think>\s*", "", text, flags=re.DOTALL)
    text = re.sub(r"<think>.*$", "", text, flags=re.DOTALL)
    return text.strip()


def llm(system, user, model, thinking=False, verbose=False):
    body = json.dumps({
        "model": model,
        "messages": [{"role":"system","content":system}, {"role":"user","content":user}],
        "temperature": 1.0, "top_p": 1.0, "stream": True,
        "thinking": {"type": "enabled" if thinking else "disabled"},
    }).encode()
    req = Request(DS_BASE, data=body, method="POST", headers={
        "Content-Type": "application/json",
        "Authorization": f"Bearer {KEY}",
    })
    full = []
    with urlopen(req, timeout=120) as resp:
        for line in resp:
            line = line.decode("utf-8","replace").strip()
            if not line or line.startswith(":"): continue
            if not line.startswith("data: "): continue
            data = line[6:]
            if data == "[DONE]": break
            try:
                c = json.loads(data)["choices"][0]["delta"].get("content","")
                if c:
                    if verbose:
                        print(c, end="", flush=True)
                    full.append(c)
            except (json.JSONDecodeError,KeyError,IndexError):
                pass
    if verbose:
        print()
    return _strip_thinking("".join(full))


# ═══════════════ Step 1-5 ═══════════════

MAX_SEARCHES = 15


def _date_system(date_ctx):
    return f"注意：当前日期是{date_ctx}。"


S1 = "你是搜索策略专家。根据用户问题生成2-3组搜索关键词，覆盖不同角度。直接输出JSON数组：[\"关键词A\",\"关键词B\"]"

S3 = """评估搜索结果质量，输出纯JSON：
{"relevant_count":N,"total":N,"sufficiency":"足够|勉强|不够","new_keywords":["新角度"]}
相关>=3且信息量够→足够。不够则给出1-2个新搜索角度。"""

S4 = "从网页正文提取与用户问题相关的关键信息。简洁要点，保留数字/日期/人名/引用。"

S5 = """基于搜索结果回答，结构如下：

## 正方观点 / 支持证据
- 观点 + 来源URL

## 反方观点 / 反对证据
- 观点 + 来源URL

## 中性事实
- 事实 + 来源URL

## 综合判断
200-300字总结 + 倾向性判断 + 置信度（高/中/低）及理由。

严格基于搜索结果，不编造，有矛盾就指出来。"""


def step1(question, date_ctx):
    system = _date_system(date_ctx) + S1
    raw = llm(system, f"用户问题：{question}", MODEL_LIGHT, verbose=False)
    try:
        qs = json.loads(raw)
        if isinstance(qs,list) and qs: return qs[:3]
    except: pass
    return [question]


def step3_single(question, date_ctx, keyword, results):
    system = _date_system(date_ctx) + S3
    t = f"「{keyword}」{len(results)}条：\n"
    for i,r in enumerate(results,1):
        t += f"  [{i}] {r['title']}\n      {r['snippet'][:200]}\n      {r['url']}\n"
    raw = llm(system, f"问题：{question}\n{t}", MODEL_HEAVY, thinking=True, verbose=False)
    try: return json.loads(raw)
    except: return {"relevant_count":0,"total":0,"sufficiency":"不够","new_keywords":[]}


def step4(question, url, content):
    if content.startswith("[X]"): return ""
    return llm(S4, f"问题：{question}\n正文：\n{content}", MODEL_LIGHT, verbose=False)


def step5(question, date_ctx, all_results, extractions):
    system = _date_system(date_ctx) + S5
    e = ""
    for kw,be,rs in all_results:
        e += f"\n--- 「{kw}」({be}) ---\n"
        for i,r in enumerate(rs,1):
            e += f"[{i}] {r['title']}\n    {r['snippet']}\n    URL: {r['url']}\n"
    if extractions:
        e += "\n\n--- 正文抓取补充 ---\n" + "\n".join(x for x in extractions if x)
    return llm(system, f"问题：{question}\n搜索结果：\n{e}", MODEL_HEAVY, thinking=True, verbose=True)


# ═══════════════ 日志 & 主流程 ═══════════════

def save_log(data):
    os.makedirs(LOG_DIR, exist_ok=True)
    tz = timezone(timedelta(hours=8))
    ts = datetime.now(tz).strftime("%Y-%m-%d_%H-%M-%S")
    fp = os.path.join(LOG_DIR, f"search_{ts}.json")
    with open(fp, "w", encoding="utf-8") as f:
        json.dump(data, f, ensure_ascii=False, indent=2)
    print(f"\n[日志] {fp}")
    return fp


def search_oracle(question, fetch_fulltext=True):
    tz = timezone(timedelta(hours=8))
    now = datetime.now(tz)
    log = {"query":question,"timestamp":now.isoformat(),"searches":[],"final_summary":""}

    weekdays = ["周一","周二","周三","周四","周五","周六","周日"]
    date_ctx = now.strftime('%Y年%m月%d日') + " " + weekdays[now.weekday()]

    print(f"问题：{question}")

    all_searches, extractions = [], []
    seen_keywords = set()
    total = 0

    queue = step1(question, date_ctx)
    seen_keywords.update(q.lower() for q in queue)
    print(f"关键词：{queue}")

    while queue and total < MAX_SEARCHES:
        kw = queue.pop(0)
        be, rs = search(kw)
        total += 1
        print(f"  [{be}] 「{kw}」→ {len(rs)} 条")
        results = [r.d() for r in rs]
        all_searches.append((kw, be, results))

        if not results:
            continue

        a = step3_single(question, date_ctx, kw, results)
        print(f"    质量：{a.get('relevant_count','?')}/{a.get('total','?')} 相关 → {a.get('sufficiency','?')}")

        if a.get("sufficiency") == "足够":
            continue

        for nk in a.get("new_keywords", []):
            nk_lower = nk.lower()
            if nk_lower not in seen_keywords:
                seen_keywords.add(nk_lower)
                queue.append(nk)
                print(f"    → 追加：{nk}")

    if fetch_fulltext:
        done = set()
        for _,_,rs in all_searches:
            for r in rs:
                u = r.get("url","")
                if u and u not in done:
                    done.add(u)
                    x = step4(question, u, fetch_content(u))
                    if x: extractions.append(x)

    if total >= MAX_SEARCHES and queue:
        print(f"  ⚠ 已达最大搜索次数({MAX_SEARCHES})，队列剩余 {len(queue)} 个关键词")

    summary = step5(question, date_ctx, all_searches, extractions)
    log["searches"] = [{"keyword":kw,"backend":be,"results":rs} for kw,be,rs in all_searches]
    log["final_summary"] = summary
    save_log(log)
    return log


if __name__ == "__main__":
    if len(sys.argv) >= 2:
        search_oracle(sys.argv[1], fetch_fulltext="--fetch" in sys.argv)
    else:
        question = input("你想搜什么？\n> ").strip()
        if not question:
            print("啥也没输入，溜了溜了～")
            sys.exit(0)
        search_oracle(question)
