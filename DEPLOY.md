# 部署到永久在线平台

这是单文件 Flask 应用，任何支持 Python / Docker 的平台都能跑。

## 方式 A：Render（免费，推荐）
1. 把本目录推到 GitHub 仓库
2. 打开 https://dashboard.render.com → New → Web Service → 选仓库
3. Build Command: `pip install -r requirements.txt`
   Start Command: `python3 -m gunicorn -c gunicorn.conf.py chyweb_site:app`
4. 免费版会休眠（约 15 分钟无访问），但不会过期

## 方式 B：Koyeb / Railway / Fly.io（Docker）
用上面的 Dockerfile 直接部署，监听端口 5001（可用 PORT 环境变量改）。

## 方式 C：自己的 VPS / 云服务器（最稳）
```bash
pip install -r requirements.txt
./start.sh
```
nginx 反代 + HTTPS 即可长期使用。

## 环境变量
- CHY_SECRET   会话密钥（务必自定义一个随机串）
- CHY_DB       数据库路径（默认 ./chy.db）
- PORT          监听端口（默认 5001）
