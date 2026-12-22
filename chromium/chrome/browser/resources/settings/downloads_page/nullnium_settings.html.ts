// Copyright (c) 2026 miniai-saka. Licensed under the MIT license.

import {html} from 'chrome://resources/lit/v3_0/lit.rollup.js';

import {getHtml as getProfileFormHtml} from './nullnium_profile_form.html.js';
import type {NullniumSettingsElement} from './nullnium_settings.js';

export function getHtml(this: NullniumSettingsElement) {
  return html`<!--_html_template_start_-->
<p role="status" ?hidden="${this.loaded_}">設定を読み込み中…</p>
<section class="section" aria-labelledby="vpn-title" ?hidden="${!this.loaded_}">
  <div class="row">
    <h2 id="vpn-title" class="grow">VPN</h2>
    <cr-button @click="${this.onAddProfileClick_}" ?disabled="${this.busy_}">
      追加
    </cr-button>
  </div>
  <p role="status">${this.getStatusLabel_()}</p>
  ${this.state_.settings.profiles.length === 0 ? html`
    <p class="secondary">VPN プロファイルを追加してください。</p>
  ` : ''}
  ${this.state_.settings.profiles.map(item => html`
    <div class="row">
      <div class="grow">
        <div>${item.name}</div>
        <div class="secondary">
          ${item.protocol === 'ikev2' ? 'IKEv2 / IPsec' : 'L2TP / IPsec'} ·
          ${item.server}
        </div>
      </div>
      <div class="actions">
        <cr-button data-id="${item.id}" @click="${this.onEditProfileClick_}">
          ${this.isProfileActive_(item.id) ? '設定を確認' : '編集'}
        </cr-button>
        <cr-button data-id="${item.id}" @click="${this.onConnectProfileClick_}"
            ?disabled="${this.busy_ || this.hasActiveProfile_()}">
          接続
        </cr-button>
        <cr-button data-id="${item.id}" @click="${this.onRemoveProfileClick_}"
            ?disabled="${this.busy_ || this.isProfileActive_(item.id)}">
          削除
        </cr-button>
      </div>
    </div>
  `)}
  <div class="actions">
    <cr-button @click="${this.onDisconnectClick_}"
        ?disabled="${this.busy_ || !this.hasActiveProfile_()}">切断</cr-button>
    <cr-button @click="${this.onDisableClick_}" ?disabled="${this.busy_}">
      VPN を無効にする
    </cr-button>
  </div>
  <p class="secondary">
    設定はすべてのタブに適用されます。OS の既定ルートは変更しません。
  </p>
</section>
<section class="section" aria-labelledby="download-title"
    ?hidden="${!this.loaded_}">
  <h2 id="download-title">詳細なダウンロード設定</h2>
  <form @submit="${this.onDownloadsSubmit_}">
    <div class="row">
      <div class="grow" id="discard-label">
        受信ファイルを破棄する（null モード）
        <p class="secondary">
          ダウンロード前に毎回確認します。ファイルを保存せず、ハッシュを計算できます。
        </p>
      </div>
      <cr-toggle aria-labelledby="discard-label"
          .checked="${this.downloads_.discard}"
          @change="${this.onDiscardChange_}"></cr-toggle>
    </div>
    <p>ハッシュ値（複数選択）</p>
    <div class="hashes">
      ${this.getHashAlgorithms_().map(item => html`
        <label class="check">
          <input type="checkbox" data-algorithm="${item}"
              .checked="${this.downloads_.algorithms.includes(item)}"
              @change="${this.onHashChange_}">
          ${item}
        </label>
      `)}
    </div>
    <div class="form-grid">
      <label>自動リトライ回数
        <input type="number" min="0" max="100" required data-field="retries"
            .value="${String(this.downloads_.retries)}"
            @input="${this.onDownloadNumberInput_}">
      </label>
      <label>初回バックオフ（秒）
        <input type="number" min="1" max="3600" required
            data-field="backoffSeconds"
            .value="${String(this.downloads_.backoffSeconds)}"
            @input="${this.onDownloadNumberInput_}">
      </label>
      <label>最大バックオフ（秒）
        <input type="number" min="1" max="86400" required
            data-field="maximumBackoffSeconds"
            .value="${String(this.downloads_.maximumBackoffSeconds)}"
            @input="${this.onDownloadNumberInput_}">
      </label>
      <label>受信タイムアウト（秒）
        <input type="number" min="5" max="86400" required
            data-field="idleTimeoutSeconds"
            .value="${String(this.downloads_.idleTimeoutSeconds)}"
            @input="${this.onDownloadNumberInput_}">
      </label>
      <label>エラーファイル
        <select @change="${this.onErrorFileChange_}">
          <option value="keep"
              ?selected="${this.downloads_.errorFile === 'keep'}">再開用に保持</option>
          <option value="delete"
              ?selected="${this.downloads_.errorFile === 'delete'}">
            リトライ終了後に削除
          </option>
        </select>
      </label>
    </div>
    <label class="check">
      <input type="checkbox" .checked="${this.downloads_.retryFromStart}"
          @change="${this.onRetryFromStartChange_}">
      サーバーがレジューム非対応の場合は最初から再試行
    </label>
    <p class="secondary">
      バックオフは再試行ごとに2倍になります。破棄した内容は再利用できないため、
      null モードの再試行は先頭から行います。ハッシュ値はダウンロード一覧で確認できます。
    </p>
    <div class="actions">
      <button type="submit" ?disabled="${this.busy_}">
        ダウンロード設定を保存
      </button>
    </div>
  </form>
</section>
<p id="message" role="status" aria-live="polite">${this.message_}</p>
<dialog id="profileDialog" aria-labelledby="profile-title"
    @close="${this.onProfileDialogClose_}">
  <form @submit="${this.onProfileSubmit_}">
    <h2 id="profile-title">
      ${this.isProfileLocked_() ? 'VPN 設定の確認' : 'VPN プロファイル'}
    </h2>
    ${this.isProfileLocked_() ? html`
      <p role="status">接続中のため設定は変更できません。</p>
    ` : ''}
    <fieldset ?disabled="${this.isProfileLocked_() || this.busy_}">
      ${getProfileFormHtml.bind(this)()}
    </fieldset>
    <p role="alert">${this.message_}</p>
    <div class="actions">
      <button type="button" @click="${this.onProfileCloseClick_}">閉じる</button>
      <button type="submit"
          ?disabled="${this.isProfileLocked_() || this.busy_}">保存</button>
    </div>
  </form>
</dialog>
<!--_html_template_end_-->`;
}
