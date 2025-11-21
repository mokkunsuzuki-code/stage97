# stage97_server.py
#
# Stage97 サーバー
# - QKD 鍵(final_key.bin) + SPHINCS+ 署名でハンドシェイク
# - AES-256-GCM セッション鍵を共有
# - その後は安全なチャットモードに移行
#   クライアントと /quit まで何度もやり取りできる

import hashlib
import socket
import os

from crypto_utils import (
    load_final_key,
    derive_aes_key,
    aes_decrypt,
    aes_encrypt,
)
from pq_sign import (
    ensure_server_keys,
    load_server_keys,
    hybrid_sign,
)
from protocol import send_with_header, recv_with_header

HOST = "127.0.0.1"
PORT = 9700  # Stage96 と被らないように別ポート


def handshake(conn: socket.socket) -> bytes:
    """
    クライアントと PQ 署名付きハンドシェイクを行い、
    共有した AES セッション鍵を返す。
    """
    # QKD で生成した共通鍵を読み込み
    final_key = load_final_key()

    # サーバー用 PQ 署名鍵を準備（なければ自動生成）
    ensure_server_keys()
    dil_pk, dil_sk, spx_pk, spx_sk = load_server_keys()

    print("✅ Stage97 サーバー: ハンドシェイク開始")

    # --- 1) クライアントノンスを受信 ---
    client_nonce = recv_with_header(conn)
    if client_nonce is None:
        raise RuntimeError("クライアントから client_nonce を受信できませんでした。")
    print(f"📥 client_nonce = {client_nonce.hex()}")

    # --- 2) サーバーノンスを生成 ---
    server_nonce = os.urandom(16)
    print(f"🧩 server_nonce = {server_nonce.hex()}")

    # --- 3) トランスクリプト（署名対象データ） ---
    key_hash = hashlib.sha256(final_key).digest()
    transcript = b"STAGE97|" + key_hash + client_nonce + server_nonce

    # --- 4) ハイブリッド署名（Dilithium + SPHINCS+）
    hybrid_sig = hybrid_sign(transcript, dil_sk, spx_sk)
    print(f"✍ PQ署名サイズ: {len(hybrid_sig)} バイト")

    # --- 5) サーバーノンスと署名を送信 ---
    send_with_header(conn, server_nonce)
    send_with_header(conn, hybrid_sig)
    print("📤 サーバーノンス + PQ署名 を送信しました。")

    # --- 6) AES セッション鍵を導出 ---
    aes_key = derive_aes_key(final_key, client_nonce, server_nonce)
    print("🔑 AES セッション鍵を導出しました。")

    return aes_key


def chat_loop(conn: socket.socket, aes_key: bytes) -> None:
    """
    クライアントと AES-GCM で保護されたチャットを行うループ。
    - クライアント → サーバー: 暗号メッセージを受信して復号
    - サーバー → クライアント: 返信を入力して暗号化・送信
    - /quit で終了
    """
    print("\n💬 安全チャットモードに入りました。")
    print("   クライアントからのメッセージを受信し、毎回返信を入力してください。")
    print("   自分の返信に /quit と入力するとチャットを終了します。\n")

    while True:
        # --- 1) クライアントから暗号メッセージ受信 ---
        packet = recv_with_header(conn)
        if packet is None:
            print("🔚 クライアントとの接続が切断されました。")
            break

        if len(packet) < 12:
            print("⚠️ 受信パケットが短すぎます。無視します。")
            continue

        nonce = packet[:12]
        ciphertext = packet[12:]

        try:
            plaintext = aes_decrypt(aes_key, nonce, ciphertext)
        except Exception as e:
            print("❌ 復号に失敗しました。改ざんの可能性があります。")
            print("   エラー:", repr(e))
            break

        try:
            client_msg = plaintext.decode("utf-8")
        except UnicodeDecodeError:
            client_msg = repr(plaintext)

        print(f"👤 Client: {client_msg}")

        # クライアント側が /quit を送ってきたら終了
        if client_msg.strip() == "/quit":
            print("🔚 クライアントから /quit が送信されたためチャットを終了します。")
            break

        # --- 2) サーバー側の返信を入力 ---
        reply = input("🧑‍💻 Server返信を入力 (/quit で終了): ")
        reply_bytes = reply.encode("utf-8")

        # AES-GCM で暗号化して送信
        r_nonce, r_ciphertext = aes_encrypt(aes_key, reply_bytes)
        send_with_header(conn, r_nonce + r_ciphertext)
        print("📤 返信メッセージを送信しました。")

        if reply.strip() == "/quit":
            print("🔚 /quit を送信したためチャットを終了します。")
            break


def main() -> None:
    print(f"🚀 Stage97 サーバー起動: {HOST}:{PORT}")

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as server:
        server.bind((HOST, PORT))
        server.listen(1)
        print("⏳ クライアントからの接続を待っています...")

        conn, addr = server.accept()
        with conn:
            print(f"✅ クライアント接続: {addr}")

            # ハンドシェイク
            try:
                aes_key = handshake(conn)
            except Exception as e:
                print("❌ ハンドシェイクでエラーが発生しました:", repr(e))
                return

            # チャットループ
            chat_loop(conn, aes_key)

    print("\n🟢 Stage97 サーバー処理を終了します。")


if __name__ == "__main__":
    main()
