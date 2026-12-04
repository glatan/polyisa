# pdfsrc — スキャン PDF 資料の読み取りパイプライン

bitsavers 等の画像スキャン PDF を、一次仕様の事実確認に使える形へ変換する補助スクリプト群である。

## 仕組み

1. `fetch`：PDF を `.cache/sources/<id>/source.pdf` に取得し、SHA-256 を表示する（著作権上リポジトリには含めず、`.cache/` は `.gitignore` 対象とする）。
2. `info`：ページ数とテキスト層の有無を判定する。テキスト層がある場合は `text` でページを検索できる。
3. `render`：指定ページを 200 DPI の PNG 画像（`.cache/sources/<id>/pages/pNNN.png`）へ変換する。
4. 事実の確認：OCR に頼らず、生成したページ画像を目視（または画像読み取り機能）で確認する。タイプライター字体や表組みに強く、前文の著作権表記の原文確認（[参照資料の台帳](../../docs/references.md) の権利欄の要件）にも利用できる。

## 使い方

```sh
sh tools/pdfsrc/setup.sh   # venv と PyMuPDF を準備（初回のみ）
V=.cache/pdfsrc-venv/bin/python
$V tools/pdfsrc/pdfsrc.py fetch <id> <url>
$V tools/pdfsrc/pdfsrc.py info <id>
$V tools/pdfsrc/pdfsrc.py render <id> [ページ,...]
$V tools/pdfsrc/pdfsrc.py text <id> <ページ>
```

## 補足

bitsavers の画像のみスキャンと同じ冊子が archive.org にある場合、OCR 層付きで品質が良いことがある。同じ版であればそちらを優先してよい。
