# 部署到 Render（CHY国际航空集团官网）

Render 网页端登录需要邮件验证，无法用脚本自动完成，所以请按下面步骤手动点几下（3 分钟）。

## 1. 先把代码放到 GitHub
Render 需要从 Git 仓库拉代码（免费版不支持直接上传 zip）。

最省事的方法：
1. 在 GitHub 新建一个空仓库（Private 也行），例如 `chy-web`
2. 把本目录的**全部文件**上传（网页端可以直接拖文件进去）：
   - chyweb_site.py
   - logo.png
   - requirements.txt
   - gunicorn.conf.py
   - files/ 目录（3 个 PDF）
3. 不要上传 `chy.db`、`uploads/`、`__pycache__/`

## 2. 在 Render 创建 Web Service
打开 https://dashboard.render.com → **New +** → **Web Service**
- 选 Connect GitHub → 选中刚才的仓库
- Name：`chy-web`（或任意）
- Region：Singapore（离国内近）
- Branch：main
- Runtime：**Python 3**
- **Build Command**：
  ```
  pip install -r requirements.txt
  ```
- **Start Command**：
  ```
  python3 -m gunicorn -c gunicorn.conf.py chyweb_site:app
  ```
- Instance Type：**Free**
- 点击 **Create Web Service**

## 3. 等 1-2 分钟
部署完成后会得到地址：
`https://chy-web-xxxx.onrender.com`

## 4. 几点说明
- **免费版 15 分钟无访问会休眠**，第一次访问会慢 30 秒左右，之后恢复
- **数据不持久**：免费实例重建会重置 `chy.db`。如果需要长期保存数据库和涂装，要在 Render 挂载持久磁盘（付费）或换 VPS
- 环境变量可在 Render 的 Environment 里加：
  - `CHY_SECRET`：随便一串随机字符（会话密钥）
  - `PORT`：不用设，Render 自动给
- 管理员账号会自动创建：**CHY9921 / CHY9921**

## 5. 如果不想用 GitHub
Render 还支持 **Public Git Repository URL**（New + → Web Service → 粘贴一个公开仓库链接）。
也可以改用 Koyeb / Railway 的 Dockerfile 方式（本目录已带 `Dockerfile`）。
