# Cloudflare Tunnel Ingress Controller
[本家](https://github.com/STRRL/cloudflare-tunnel-ingress-controller/tree/master)を勝手に改造し設定できる項目を増やしました。詳しい使い方は本家を見てください。


## Cloudflare Access

Ingress に次のアノテーションを付けると、そのホスト名を Cloudflare Access で保護します。付けなければ Access は使いません。

```yaml
metadata:
  annotations:
    cloudflared-ingress.mumeinosato.github.io/access-policy: "keycloak-users"
```

値は Zero Trust で作成した再利用可能ポリシーの名前です。カンマ区切りで複数指定でき、先に書いたものが優先されます。

- API トークンに、アカウントの `Access: Apps and Policies` の編集権限が必要です。アノテーションを使わない場合は不要です。
- Access アプリは `<ホスト名> [k8s:<トンネル名>]` という名前で作成します。この名前で管理対象を見分けるので、変更しないでください。
- アノテーションか Ingress を消すと、コントローラーが作成した Access アプリも削除します。
- 手動で作成した Access アプリがあるホスト名では、そのアプリを変更せず、エラーをログに出します。切り替えるには手動のアプリを削除してください。削除してから新しいアプリができるまでは保護されません。
- ポリシー名の誤りなどで保護できないホスト名は公開しません。すでに Access アプリがある場合は、その設定のまま公開を続けます。
- 同じホスト名を複数の Ingress で使う場合、1つでもアノテーションがあればホスト名全体を保護します。指定が食い違う場合はエラーになります。

## License

This project is licensed under the MIT License. See the LICENSE file for details.
