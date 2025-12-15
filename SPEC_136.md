Stage136 SPEC
SPHINCS+-Signed Rekey Authorization (Server-Authoritative)

MIT License © 2025 Motohiro Suzuki

1. 概要（Overview）

Stage136 は、QSP（Quantum-Safe Protocol）プロジェクトにおいて、
REKEY（鍵再生成・鍵更新）の正当性を、実際のPQC署名（SPHINCS+）によって保証する
最初の段階である。

本段階では、

鍵更新が正規のサーバーによって承認された操作であること

攻撃者や中間者が偽のREKEYを注入できないこと

を、暗号学的署名検証により保証する。

2. 設計思想（Design Philosophy）
サーバー権威モデル（Server-Authoritative）

Stage136では、以下の役割分担を明確にする：

サーバー

鍵管理の権威

REKEY要求を評価・承認

SPHINCS+でREKEY承認データに署名

クライアント

REKEYを要求することは可能

ただし、署名検証に成功した場合のみREKEYを適用

サーバー署名がないREKEYは必ず拒否

👉 これは TLS / PKI / QUIC などの現実世界のセキュリティ設計と同一の思想である。

3. 脅威モデル（Threat Model）

本段階で想定する脅威：

中間者（MITM）による偽REKEY注入

セッションハイジャック後の鍵更新乗っ取り

フォールバック悪用による鍵ロールバック

不正な再鍵生成による通信内容解読

Stage136は、これらを 「署名検証失敗＝即拒否」 という単純かつ強力な規則で遮断する。

4. REKEY署名フロー（Protocol Flow）
4.1 正常フロー

クライアント → サーバー
REKEY_REQUEST

サーバー

新しい鍵素材（epoch+1）を生成

以下のデータを構築：

rekey_payload = {
  session_id,
  old_epoch,
  new_epoch,
  key_material_hash,
  timestamp
}


サーバー

SPHINCS+秘密鍵で rekey_payload に署名

サーバー → クライアント
REKEY_SIGNED
（payload + signature）

クライアント

SPHINCS+公開鍵で署名検証

成功した場合のみ REKEY を適用

失敗した場合は即セッション破棄

5. 暗号要素（Cryptographic Components）
使用アルゴリズム
目的	アルゴリズム
REKEY正当性保証	SPHINCS+（実装）
通信暗号	AES-GCM / AEAD（既存QSP）
鍵派生	HKDF
鍵管理	Epoch-based Key Manager

※ Stage136では デモ用パラメータ を用いるが、
署名処理そのものは実在するSPHINCS+実装を使用する。

6. フレーム定義（Frame Types）
Frame	説明
REKEY_REQUEST	クライアントからの再鍵要求
REKEY_SIGNED	サーバー署名付きREKEY
ERROR_INVALID_SIGNATURE	署名検証失敗
ERROR_REKEY_REJECTED	サーバー拒否
7. 検証ルール（Validation Rules）

クライアントは以下を必須チェックとする：

SPHINCS+署名検証が成功しているか

session_id が一致しているか

old_epoch が現在のepochと一致しているか

new_epoch = old_epoch + 1 であるか

時刻が許容範囲内か

1つでも失敗した場合、即セッションを破棄する。

8. 成功条件（Success Criteria）

Stage136 が成功とみなされる条件：

正規REKEYは問題なく更新される

署名改ざん時、必ずREKEYが拒否される

fuzzテスト時もREKEY署名検証が破られない

署名なしREKEYが一切通らない

9. Stage135 との違い
項目	Stage135	Stage136
REKEY	機構あり	署名付きで正当性保証
攻撃耐性	高	暗号学的保証
PQC	なし	SPHINCS+使用
実運用適合	中	高
10. 次段階への布石（Future Work）

Stage136 の次に可能な拡張：

Stage137：相互署名（クライアント合意モデル）

Stage138：QKD実鍵 × PQC署名 × フォールバック統合

Stage139：多拠点サーバー署名（分散権威）

まとめ（Summary）

Stage136 は、

「鍵更新は、正当な権威が署名したときのみ成立する」

という、
量子時代にも通用する現実的セキュリティ原則を
QSPに初めて実装する段階である。