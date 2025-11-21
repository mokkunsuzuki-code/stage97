Stage97 は、
QKD（量子鍵配送）で生成した鍵 と
PQC（ポスト量子暗号）SPHINCS+署名 を組み合わせた
「量子安全なハンドシェイク ＋ チャット通信」を実装しています。

TLS を使わず、
純粋なソケット通信で TLS級の安全性を自作する
という高度な内容です。

✨ 特徴

QKD で生成した共通鍵 final_key.bin を利用

PQ署名（SPHINCS+）で相互認証

AES-256-GCM による暗号通信

完全にライブラリ最小構成（全て Python 標準＋pysphincs）

手作り TLS 1.3 の基礎を構築できる

🚀 実行方法
① サーバー起動
python stage97_server.py

② クライアント起動
python stage97_client.py

📂 構成ファイル
stage97/
 ├── stage97_client.py
 ├── stage97_server.py
 ├── protocol.py
 ├── pq_sign.py
 ├── crypto_utils.py
 └── final_key.bin