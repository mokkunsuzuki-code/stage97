# stage97_client.py
#
# Stage97 クライアント
# - Stage96 と同じく QKD 鍵 + SPHINCS+ 署名を使ってサーバーの正当性を確認
# - AES-256-GCM セッション鍵を共有
# - その後は「安全なチャットモード」
#   * 自分のメッセージを暗号化して送信
#   * サーバーからの暗号返信を復号して表示
#   * /quit で終了

import hashlib
import socket

from crypto_utils import load_final_key, derive_aes_key, aes_encrypt, aes_decrypt
from pq_sign import load_public_keys, hybrid_verify
from protocol import send_with_header, recv_with_header

HOST = "127.0.0.1"
PORT = 9700  # server と同じポート


def handshake(sock: socket.socket) -> bytes:
    """サーバーとハンドシェイクして AES セッション鍵を返す。"""
    final_key = load_final_key()
    dil_pk, spx_pk = load_public_keys()

    print("✅ Stage97 クライアント: ハンドシェイク開始")

    import os

    # --- 1) クライアントノンスを生成して送信 ---
    client_nonce = os.urandom(16)
    print(f"🧩 client_nonce = {client_nonce.hex()}")

    send_with_header(sock, client_nonce)
    print("📤 client_nonce を送信しました。")

    # --- 2) サーバーノンスと PQ 署名を受信 ---
    server_nonce = recv_with_header(sock)
    hybrid_sig = recv_with_header(sock)

    if server_nonce is None or hybrid_sig is None:
        raise RuntimeError("サーバーからのハンドシェイク応答を受信できませんでした。")

    print(f"📥 server_nonce = {server_nonce.hex()}")
    print(f"📥 PQ署名サイズ = {len(hybrid_sig)} バイト")

    # --- 3) トランスクリプトを再計算して署名検証 ---
    key_hash = hashlib.sha256(final_key).digest()
    transcript = b"STAGE97|" + key_hash + client_nonce + server_nonce

    if not hybrid_verify(transcript, hybrid_sig, dil_pk, spx_pk):
        raise RuntimeError("PQ署名の検証に失敗しました。MITM攻撃の可能性があります。")

    print("✅ PQ署名の検証に成功しました。サーバーの正当性を確認。")

    # --- 4) 共通 AES 鍵を導出 ---
    aes_key = derive_aes_key(final_key, client_nonce, server_nonce)
    print("🔑 AES セッション鍵を導出しました。")

    return aes_key


def chat_loop(sock: socket.socket, aes_key: bytes) -> None:
    """
    サーバーと安全なチャットを行うループ。
    - 自分のメッセージを暗号化して送信
    - サーバーの返信を受信して復号
    - /quit で終了
    """
    print("\n💬 安全チャットモードに入りました。")
    print("   /quit と入力するとチャットを終了します。\n")

    while True:
        # 1) 自分のメッセージを入力
        msg = input("👤 You: ")
        plaintext = msg.encode("utf-8")

        # 暗号化して送信
        nonce, ciphertext = aes_encrypt(aes_key, plaintext)
        packet = nonce + ciphertext
        send_with_header(sock, packet)
        print("📤 メッセージを送信しました。")

        if msg.strip() == "/quit":
            print("🔚 /quit を送信したためチャットを終了します。")
            break

        # 2) サーバーから返信を受信
        reply_packet = recv_with_header(sock)
        if reply_packet is None:
            print("🔚 サーバーとの接続が切断されました。")
            break

        if len(reply_packet) < 12:
            print("⚠️ 受信パケットが短すぎます。無視します。")
            continue

        r_nonce = reply_packet[:12]
        r_ciphertext = reply_packet[12:]

        try:
            reply_plain = aes_decrypt(aes_key, r_nonce, r_ciphertext)
        except Exception as e:
            print("❌ 返信メッセージの復号に失敗しました。")
            print("   エラー:", repr(e))
            break

        try:
            reply_msg = reply_plain.decode("utf-8")
        except UnicodeDecodeError:
            reply_msg = repr(reply_plain)

        print(f"🧑‍💻 Server: {reply_msg}")

        if reply_msg.strip() == "/quit":
            print("🔚 サーバーから /quit が送信されたため終了します。")
            break


def main() -> None:
    print(f"🚀 Stage97 クライアント起動: 接続先 {HOST}:{PORT}")

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        print("⏳ サーバーに接続中...")
        sock.connect((HOST, PORT))
        print("✅ サーバーに接続しました。")

        # ハンドシェイク
        try:
            aes_key = handshake(sock)
        except Exception as e:
            print("❌ ハンドシェイクでエラーが発生しました:", repr(e))
            return

        # チャットループ
        chat_loop(sock, aes_key)

    print("\n🟢 Stage97 クライアント処理を終了します。")


if __name__ == "__main__":
    main()
