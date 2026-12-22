// Copyright (c) 2026 miniai-saka. Licensed under the MIT license.
import {html} from 'chrome://resources/lit/v3_0/lit.rollup.js';

export interface VpnProfile {
  [key: string]: string|number|boolean|undefined;
  id: string;
  name: string;
  protocol: string;
  server: string;
}

export function newProfile(): VpnProfile {
  return {id: crypto.randomUUID(), name: '', protocol: 'ikev2', server: '',
    endpointAddress: '', identity: '', identityKind: 2, serverIdentity: '',
    userName: '', password: '', psk: '', cipher: 'aes128', integrity: 'sha1',
    dhGroup: 14, mtu: 1360, dpdSeconds: 30, childRekeySeconds: 3300,
    ikeRekeySeconds: 25200, autoReconnect: true, killSwitch: true,
    alwaysOn: false, startup: false, defaultRoute: true, includedNetworks: ''};
}

export function profileForm(profile: VpnProfile, update: (key: string, value: string|number|boolean) => void) {
  const text = (key: string, label: string, required = false, secret = false) => html`
    <label>${label}<input name="${key}" type="${secret ? 'password' : 'text'}"
        .value="${String(profile[key] ?? '')}" ?required="${required}"
        maxlength="${key === 'name' ? 160 : 1024}" autocomplete="off"
        placeholder="${secret && profile[key === 'psk' ? 'hasPsk' : 'hasPassword'] ? '登録済み · 空欄で維持' : ''}"
        @input="${(event: Event) => update(key, (event.target as HTMLInputElement).value)}"></label>`;
  const number = (key: string, label: string, min: number, max: number) => html`
    <label>${label}<input name="${key}" type="number" min="${min}" max="${max}" required
        .value="${String(profile[key] ?? '')}"
        @input="${(event: Event) => update(key, (event.target as HTMLInputElement).valueAsNumber)}"></label>`;
  const select = (key: string, label: string, options: Array<[string|number, string]>) => html`
    <label>${label}<select name="${key}" @change="${(event: Event) => {
      const value = (event.target as HTMLSelectElement).value;
      update(key, typeof profile[key] === 'number' ? Number(value) : value);
    }}">${options.map(([value, name]) => html`<option value="${value}" ?selected="${profile[key] === value}">${name}</option>`)}</select></label>`;
  const toggle = (key: string, label: string) => html`<label class="check"><input type="checkbox"
      .checked="${Boolean(profile[key])}" @change="${(event: Event) => update(key, (event.target as HTMLInputElement).checked)}">${label}</label>`;
  return html`
    <div class="form-grid">
      ${text('name', 'プロファイル名', true)}
      ${select('protocol', 'VPN の種類', [['ikev2', 'IKEv2 / IPsec PSK'], ['l2tp', 'L2TP / IPsec PSK']])}
      ${text('server', 'サーバーのドメインまたは IPv4', true)}
      ${text('endpointAddress', '接続先の固定 IPv4（任意）')}
      ${text('identity', 'IPSec ID / ローカル ID', profile.protocol === 'ikev2')}
      ${select('identityKind', 'ID の種類', [[2, 'FQDN'], [3, 'メール形式'], [1, 'IPv4'], [11, 'KEY ID']])}
      ${text('serverIdentity', 'サーバー ID（任意）')}
      ${text('psk', '事前共有鍵', !profile['hasPsk'], true)}
      ${profile.protocol === 'l2tp' ? html`
        ${text('userName', 'PPP ユーザー名', true)}
        ${text('password', 'PPP パスワード（MSCHAP-v2）', !profile['hasPassword'], true)}
        ${select('cipher', '暗号アルゴリズム', [['aes128', 'AES-128-CBC'], ['aes256', 'AES-256-CBC']])}
        ${select('integrity', '認証アルゴリズム', [['sha1', 'HMAC-SHA-1'], ['sha256', 'HMAC-SHA-256']])}
      ` : ''}
      ${select('dhGroup', 'DH グループ', profile.protocol === 'l2tp' ? [[14, '14 · MODP 2048'], [2, '2 · MODP 1024']] : [[14, '14 · MODP 2048'], [19, '19 · ECP 256'], [20, '20 · ECP 384']])}
      ${number('mtu', 'MTU（バイト）', 576, 1400)}
      ${number('dpdSeconds', 'Keep-Alive / DPD 間隔（秒）', 5, 600)}
      ${number('childRekeySeconds', 'IPsec SA リキー間隔（秒）', 60, 86400)}
      ${number('ikeRekeySeconds', 'IKE SA リキー間隔（秒）', 300, 604800)}
    </div>
    <p class="secondary">IKEv2 は INFORMATIONAL、L2TP は IKEv1 DPD を使用します。SA の期限が短い場合は相手側の期限が優先されます。</p>
    ${toggle('autoReconnect', '自動再接続')}
    ${toggle('killSwitch', 'キルスイッチ · 切断中もブラウザーの通信を遮断')}
    ${toggle('alwaysOn', '常時接続 · ブラウザー起動時に接続し、切断時に再接続')}
    ${toggle('startup', 'OS ログイン時に nullnium を起動')}
    ${toggle('defaultRoute', 'VPN をブラウザー内の既定ルートにする')}
    ${!profile['defaultRoute'] ? text('includedNetworks', 'VPN を許可する IPv4 ネットワーク（CIDR、カンマ区切り）', true) : ''}
    <p class="secondary">OS の既定ルートは変更しません。既定ルートを無効にすると、指定外の宛先を遮断します。IPv6 と直接の WebRTC 接続は遮断します。</p>`;
}
