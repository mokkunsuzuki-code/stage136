Stage136 – Signed REKEY & Fuzz-Resilient Secure Transport

MIT License © 2025 鈴木基弘

---

## 概要（Overview）

Stage136 は、QSP（Quantum-Safe Protocol）プロジェクトにおいて  
**「鍵更新（REKEY）の正当性を署名で保証する」** ことを初めて実装した段階である。

本ステージでは、  
- サーバー権威モデルによる **署名付き REKEY**
- 高スループット通信の維持
- 不正入力・攻撃入力に対する **fuzz 耐性**

を同時に満たすことを目的としている。

---

## 本ステージで検証したこと

- サーバーが生成した REKEY 情報に対し、署名による正当性保証を付与
- クライアントは署名検証を通過した場合のみ epoch を更新
- 鍵更新中・更新後の通信が継続可能であること
- 不正フレーム・ランダムバイト・短縮ヘッダなどの入力を
  **復号前に拒否** できること

---

## 特徴（Features）

- 非同期クライアント / サーバー構成
- epoch ベースの鍵更新（REKEY）
- サーバー権威モデルによる署名付き鍵更新
- AEAD による暗号化（デモ構成）
- フレーム構造検証を復号前に実施
- fuzz テストによる耐攻撃性検証
- ベンチマークによる性能測定

---

## ディレクトリ構成

stage136/
├── api/
│ ├── qsp_client_async.py
│ └── qsp_server_async.py
├── diagnostics/
│ └── fuzz_tester.py
├── qsp_core/
│ ├── key_epoch.py
│ ├── key_manager.py
│ ├── key_switch.py
│ ├── sig_adapter.py
│ └── ...
├── transport/
│ └── message_frame.py
├── run_server136.py
├── run_client136.py
├── run_bench136_text.py
├── run_fuzz136.py
├── SPEC_136.md
├── README.md
└── LICENSE

yaml
コードをコピーする

---

## 実行方法

### サーバー起動
```bash
python3 run_server136.py
クライアント通信（REKEY 含む）
bash
コードをコピーする
python3 run_client136.py
ベンチマーク
bash
コードをコピーする
python3 run_bench136_text.py
fuzz テスト
bash
コードをコピーする
python3 run_fuzz136.py
fuzz テスト結果（要点）
不正マジック値 / ランダムバイト / ヘッダ不足入力を送信

サーバーは例外を捕捉し、セッションを安全にクローズ

プロセス停止・鍵状態破壊・他セッションへの影響なし

これは 「復号前防御が正しく機能している」 ことを示す。

まとめ（Summary）
Stage136 は、

「鍵更新は、正当な権威が署名した場合のみ成立する」

という原則を、
実コード・実通信・実攻撃耐性 の形で示した段階である。

量子時代・PQC 時代を見据えた、
現実的なセキュアトランスポート設計の一里塚となる。

License
MIT License © 2025 鈴木基弘