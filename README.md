# Search-Wisp

A zero-dependency LLM-powered search tool. One `.py` file, pure stdlib, no pip install needed.

## How it works

```
Question → LLM splits into keywords → searches one by one → evaluates each batch → adds new angles if needed → summarizes
```

- **Streaming incremental search**: search one keyword, evaluate quality, add new angles on the fly — no batch round-trips that look like hangs
- **Multi-backend fallback**: Bing (direct in China) → DuckDuckGo → Serper → SearXNG, each retries 3× before skipping
- **Date injection**: system prompt includes current date, so "yesterday" / "this week" queries get accurate keywords
- **Fulltext fetching**: grabs page content for deeper summarization (off by default — CLI needs `--fetch`, interactive mode asks y/N, capped at 5 pages per run)
- **Clean output**: intermediate LLM calls are silent, only search counts + final streaming summary shown

## Usage

```bash
# Set your DeepSeek API key (any of these work)
export DEEPSEEK_API_KEY=sk-xxx

# Or put it in a file next to the script
echo "sk-xxx" > api_key.txt

# Run
python search_oracle.py "What happened with OpenAI yesterday?"

# Or pipe a question
python search_oracle.py "何为神性，何又为人性"
```

Optional backends (set env vars):
- `SERPER_API_KEY` — Google via Serper
- `SEARXNG_BASE_URL` — self-hosted SearXNG instance

## Config

Edit the top of `search_oracle.py`:

| Var | Default | |
|---|---|---|
| `MODEL_HEAVY` | `deepseek-v4-pro` | quality eval + summarization |
| `MODEL_LIGHT` | `deepseek-v4-flash` | keyword splitting + content extraction |
| `MAX_SEARCHES` | `15` | max total searches before stopping |
| `MAX_RESULTS` | `10` | results per search |
| `MAX_CONTENT` | `5000` | chars per fetched page |

---

# Search-Wisp / 搜索精灵

零依赖，LLM 驱动的搜索玩具。一个 `.py` 文件，纯标准库，不装任何 pip 包。

## 工作原理

```
问题 → LLM 拆关键词 → 逐个搜索 → 每个搜完马上评质量 → 不够当场补新角度 → 够了就汇总
```

- **流式增量搜索**：搜一个评一个补一个，不会像批量轮次那样看着像卡死
- **多后端降级**：Bing（国内直连）→ DuckDuckGo → Serper → SearXNG，每个挂掉前重试 3 次
- **日期注入**：system prompt 里带上当前日期，"昨天""本周"之类的问题能拆出正确关键词
- **正文抓取**：拉网页全文做深度摘要（默认关闭：命令行需加 `--fetch`，交互模式会询问，每轮最多抓 5 页）
- **输出清洁**：中间 LLM 调用静默，只显示搜索计数 + 最终流式汇总

## 用法

```bash
# 配 DeepSeek API key（任选一种）
export DEEPSEEK_API_KEY=sk-xxx

# 或者在脚本旁边放文件
echo "sk-xxx" > api_key.txt

# 跑
python search_oracle.py "昨天影视飓风发生啥了"
```

可选后端（设环境变量）：
- `SERPER_API_KEY` — Google 搜索（走 Serper）
- `SEARXNG_BASE_URL` — 自建 SearXNG 实例

## 配置

改 `search_oracle.py` 顶部的变量就行：

| 变量 | 默认值 | 说明 |
|---|---|---|
| `MODEL_HEAVY` | `deepseek-v4-pro` | 评质量 + 汇总 |
| `MODEL_LIGHT` | `deepseek-v4-flash` | 拆关键词 + 正文提取 |
| `MAX_SEARCHES` | `15` | 最多搜多少次停止 |
| `MAX_RESULTS` | `10` | 每次搜索返回几条 |
| `MAX_CONTENT` | `5000` | 每页抓取最多多少字符 |
