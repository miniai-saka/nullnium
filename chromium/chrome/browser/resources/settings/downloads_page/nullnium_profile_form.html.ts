// Copyright (c) 2026 miniai-saka. Licensed under the MIT license.

import {html} from 'chrome://resources/lit/v3_0/lit.rollup.js';

import type {NullniumSettingsElement} from './nullnium_settings.js';

export function getHtml(this: NullniumSettingsElement) {
  return html`<!--_html_template_start_-->
<div class="form-grid">
  <label>プロファイル名
    <input data-field="name" type="text" maxlength="160" required
        .value="${this.selected_.name}" @input="${this.onProfileTextInput_}">
  </label>
  <label>VPN の種類
    <select data-field="protocol" @change="${this.onProfileSelectChange_}">
      <option value="ikev2" ?selected="${this.selected_.protocol === 'ikev2'}">
        IKEv2 / IPsec PSK
      </option>
      <option value="l2tp" ?selected="${this.selected_.protocol === 'l2tp'}">
        L2TP / IPsec PSK
      </option>
    </select>
  </label>
  <label>サーバーのドメインまたは IPv4
    <input data-field="server" type="text" maxlength="1024" required
        .value="${this.selected_.server}" @input="${this.onProfileTextInput_}">
  </label>
  <label>接続先の固定 IPv4（任意）
    <input data-field="endpointAddress" type="text" maxlength="1024"
        .value="${this.selected_.endpointAddress}"
        @input="${this.onProfileTextInput_}">
  </label>
  <label>IPSec ID / ローカル ID
    <input data-field="identity" type="text" maxlength="1024"
        ?required="${this.selected_.protocol === 'ikev2'}"
        .value="${this.selected_.identity}" @input="${this.onProfileTextInput_}">
  </label>
  <label>ID の種類
    <select data-field="identityKind" @change="${this.onProfileSelectChange_}">
      <option value="2" ?selected="${this.selected_.identityKind === 2}">FQDN</option>
      <option value="3" ?selected="${this.selected_.identityKind === 3}">メール形式</option>
      <option value="1" ?selected="${this.selected_.identityKind === 1}">IPv4</option>
      <option value="11" ?selected="${this.selected_.identityKind === 11}">KEY ID</option>
    </select>
  </label>
  <label>サーバー ID（任意）
    <input data-field="serverIdentity" type="text" maxlength="1024"
        .value="${this.selected_.serverIdentity}"
        @input="${this.onProfileTextInput_}">
  </label>
  <label>事前共有鍵
    <input data-field="psk" type="password" maxlength="1024" autocomplete="off"
        ?required="${!this.selected_.hasPsk}"
        .value="${this.selected_.psk ?? ''}"
        placeholder="${this.selected_.hasPsk ? '登録済み · 空欄で維持' : ''}"
        @input="${this.onProfileTextInput_}">
  </label>
  ${this.selected_.protocol === 'l2tp' ? html`
    <label>PPP ユーザー名
      <input data-field="userName" type="text" maxlength="1024" required
          .value="${this.selected_.userName}"
          @input="${this.onProfileTextInput_}">
    </label>
    <label>PPP パスワード（MSCHAP-v2）
      <input data-field="password" type="password" maxlength="1024"
          autocomplete="off" ?required="${!this.selected_.hasPassword}"
          .value="${this.selected_.password ?? ''}"
          placeholder="${this.selected_.hasPassword ? '登録済み · 空欄で維持' : ''}"
          @input="${this.onProfileTextInput_}">
    </label>
    <label>暗号アルゴリズム
      <select data-field="cipher" @change="${this.onProfileSelectChange_}">
        <option value="aes128" ?selected="${this.selected_.cipher === 'aes128'}">
          AES-128-CBC
        </option>
        <option value="aes256" ?selected="${this.selected_.cipher === 'aes256'}">
          AES-256-CBC
        </option>
      </select>
    </label>
    <label>認証アルゴリズム
      <select data-field="integrity" @change="${this.onProfileSelectChange_}">
        <option value="sha1" ?selected="${this.selected_.integrity === 'sha1'}">
          HMAC-SHA-1
        </option>
        <option value="sha256" ?selected="${this.selected_.integrity === 'sha256'}">
          HMAC-SHA-256
        </option>
      </select>
    </label>
  ` : ''}
  <label>DH グループ
    <select data-field="dhGroup" @change="${this.onProfileSelectChange_}">
      <option value="14" ?selected="${this.selected_.dhGroup === 14}">
        14 · MODP 2048
      </option>
      ${this.selected_.protocol === 'l2tp' ? html`
        <option value="2" ?selected="${this.selected_.dhGroup === 2}">
          2 · MODP 1024
        </option>
      ` : html`
        <option value="19" ?selected="${this.selected_.dhGroup === 19}">
          19 · ECP 256
        </option>
        <option value="20" ?selected="${this.selected_.dhGroup === 20}">
          20 · ECP 384
        </option>
      `}
    </select>
  </label>
  <label>MTU（バイト）
    <input data-field="mtu" type="number" min="576" max="1400" required
        .value="${String(this.selected_.mtu)}"
        @input="${this.onProfileNumberInput_}">
  </label>
  <label>Keep-Alive / DPD 間隔（秒）
    <input data-field="dpdSeconds" type="number" min="5" max="600" required
        .value="${String(this.selected_.dpdSeconds)}"
        @input="${this.onProfileNumberInput_}">
  </label>
  <label>IPsec SA リキー間隔（秒）
    <input data-field="childRekeySeconds" type="number" min="60" max="86400"
        required .value="${String(this.selected_.childRekeySeconds)}"
        @input="${this.onProfileNumberInput_}">
  </label>
  <label>IKE SA リキー間隔（秒）
    <input data-field="ikeRekeySeconds" type="number" min="300" max="604800"
        required .value="${String(this.selected_.ikeRekeySeconds)}"
        @input="${this.onProfileNumberInput_}">
  </label>
</div>
<p class="secondary">
  IKEv2 は INFORMATIONAL、L2TP は IKEv1 DPD を使用します。
  SA の期限が短い場合は相手側の期限が優先されます。
</p>
<label class="check">
  <input data-field="autoReconnect" type="checkbox"
      .checked="${this.selected_.autoReconnect}"
      @change="${this.onProfileToggleChange_}">自動再接続
</label>
<label class="check">
  <input data-field="killSwitch" type="checkbox"
      .checked="${this.selected_.killSwitch}"
      @change="${this.onProfileToggleChange_}">
  キルスイッチ · 切断中もブラウザーの通信を遮断
</label>
<label class="check">
  <input data-field="alwaysOn" type="checkbox"
      .checked="${this.selected_.alwaysOn}"
      @change="${this.onProfileToggleChange_}">
  常時接続 · ブラウザー起動時に接続し、切断時に再接続
</label>
<label class="check">
  <input data-field="startup" type="checkbox" .checked="${this.selected_.startup}"
      @change="${this.onProfileToggleChange_}">
  OS ログイン時に nullnium を起動
</label>
<label class="check">
  <input data-field="defaultRoute" type="checkbox"
      .checked="${this.selected_.defaultRoute}"
      @change="${this.onProfileToggleChange_}">
  VPN をブラウザー内の既定ルートにする
</label>
${!this.selected_.defaultRoute ? html`
  <label>VPN を許可する IPv4 ネットワーク（CIDR、カンマ区切り）
    <input data-field="includedNetworks" type="text" maxlength="1024" required
        .value="${this.selected_.includedNetworks}"
        @input="${this.onProfileTextInput_}">
  </label>
` : ''}
<p class="secondary">
  OS の既定ルートは変更しません。既定ルートを無効にすると、指定外の宛先を遮断します。
  IPv6 と直接の WebRTC 接続は遮断します。
</p>
<!--_html_template_end_-->`;
}
