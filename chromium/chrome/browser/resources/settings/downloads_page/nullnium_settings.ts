// Copyright (c) 2026 miniai-saka. Licensed under the MIT license.
import 'chrome://resources/cr_elements/cr_button/cr_button.js';
import 'chrome://resources/cr_elements/cr_toggle/cr_toggle.js';
import '../settings_page/settings_section.js';
import {WebUiListenerMixinLit} from 'chrome://resources/cr_elements/web_ui_listener_mixin_lit.js';
import {sendWithPromise} from 'chrome://resources/js/cr.js';
import {CrLitElement, css, html} from 'chrome://resources/lit/v3_0/lit.rollup.js';
import {newProfile, profileForm} from './nullnium_profile_form.js';
import type {VpnProfile} from './nullnium_profile_form.js';

interface Downloads {
  discard: boolean;
  algorithms: string[];
  retries: number;
  backoffSeconds: number;
  maximumBackoffSeconds: number;
  idleTimeoutSeconds: number;
  retryFromStart: boolean;
  errorFile: string;
}
interface State {
  settings: {profiles: VpnProfile[], downloads: Downloads};
  runtime: {state: string, profileId?: string};
}
const hashes = ['SHA-256', 'MD5', 'SHA-512', 'SHA-1', 'SHA-384', 'SHA3-224',
  'SHA3-256', 'SHA3-384', 'SHA3-512', 'BLAKE2b-512', 'BLAKE2s-256', 'BLAKE3-256',
  'CRC16-ARC', 'CRC16-CCITT-FALSE', 'CRC16-MODBUS', 'CRC16-X25', 'CRC32', 'CRC32C'];
const statuses: Record<string, string> = {ready: '準備完了', disconnected: 'VPN 未接続',
  connecting: '接続中', connected: '接続済み', retrying: '再接続を待機中',
  blocked: '通信を遮断中', error: '接続に失敗しました · 通信は遮断されています',
  helper_failed: '通信機能が終了しました · ブラウザーを再起動してください'};

class NullniumSettings extends WebUiListenerMixinLit(CrLitElement) {
  static get is() { return 'nullnium-settings'; }
  static override get properties() {
    return {state_: {type: Object}, downloads_: {type: Object}, selected_: {type: Object},
      message_: {type: String}, busy_: {type: Boolean}};
  }
  private accessor state_: State|null = null;
  private accessor downloads_: Downloads|null = null;
  private accessor selected_: VpnProfile|null = null;
  private accessor message_: string = '';
  private accessor busy_: boolean = false;
  static override get styles() { return css`
    :host { display:block; color:var(--cr-primary-text-color); font-size:13px; }
    h2 { font-size:16px; font-weight:500; margin:0; }
    p { line-height:1.6; }
    .section { padding:20px; background:var(--cr-card-background-color); border-radius:8px; margin-block:16px; }
    .row { display:flex; align-items:center; gap:16px; padding-block:12px; }
    .row + .row { border-top:1px solid var(--cr-separator-color); }
    .grow { flex:1; min-width:0; overflow-wrap:anywhere; }
    .secondary { color:var(--cr-secondary-text-color); }
    .actions { display:flex; gap:8px; justify-content:flex-end; flex-wrap:wrap; }
    .hashes, .form-grid { display:grid; grid-template-columns:repeat(2,minmax(0,1fr)); gap:16px; }
    label { display:flex; flex-direction:column; gap:8px; margin-block:8px; }
    label.check { flex-direction:row; align-items:center; }
    input:not([type=checkbox]), select { box-sizing:border-box; width:100%; padding:8px; border:1px solid var(--cr-separator-color); border-radius:4px; background:var(--cr-input-background-color,var(--cr-card-background-color)); color:inherit; font:inherit; }
    input:focus-visible, select:focus-visible, button:focus-visible { outline:2px solid var(--cr-focus-outline-color); outline-offset:2px; }
    input[type=checkbox] { width:16px; height:16px; accent-color:var(--cr-link-color); }
    button { color:var(--cr-link-color); background:transparent; border:1px solid var(--cr-separator-color); padding:8px 16px; border-radius:20px; font:inherit; cursor:pointer; }
    button:disabled, fieldset:disabled { opacity:.55; cursor:default; }
    dialog { box-sizing:border-box; width:min(720px,calc(100vw - 32px)); max-height:calc(100vh - 48px); overflow:auto; border:0; border-radius:12px; padding:24px; background:var(--cr-dialog-background-color,var(--cr-card-background-color)); color:inherit; }
    dialog::backdrop { background:rgb(0 0 0 / 35%); }
    fieldset { border:0; padding:0; margin:16px 0; min-width:0; }
    #message { min-height:20px; padding-inline:20px; color:var(--cr-primary-text-color); }
    @media (max-width:600px) { .form-grid,.hashes { grid-template-columns:1fr; } .row { flex-wrap:wrap; } .section { padding:16px; } }
  `; }
  override firstUpdated() {
    this.addWebUiListener('nullnium-state-changed', (state: State) => this.acceptState_(state));
    sendWithPromise<State>('getNullniumState').then(state => this.acceptState_(state))
        .catch(() => this.message_ = '設定を読み込めませんでした。ページを開き直してください。');
  }
  private acceptState_(state: State) {
    this.state_ = state;
    this.downloads_ ??= structuredClone(state.settings.downloads);
  }
  private async mutate_(action: string, payload: object = {}): Promise<boolean> {
    this.busy_ = true;
    try {
      const result = await sendWithPromise<{error: string, state: State}>('mutateNullnium', action, payload);
      this.acceptState_(result.state);
      this.message_ = result.error || '保存しました';
      return !result.error;
    } catch { this.message_ = '操作に失敗しました。'; return false; }
    finally { this.busy_ = false; }
  }
  private locked_(): boolean { return Boolean(this.selected_ && this.state_?.runtime.profileId === this.selected_.id); }
  private async edit_(profile?: VpnProfile) {
    this.message_ = '';
    this.selected_ = profile ? {...newProfile(), ...structuredClone(profile), psk: '', password: ''} : newProfile();
    await this.updateComplete;
    this.shadowRoot!.querySelector<HTMLDialogElement>('#profile-dialog')!.showModal();
  }
  private async saveProfile_(event: Event) {
    event.preventDefault();
    if (!this.selected_ || this.locked_()) return;
    if (await this.mutate_('saveProfile', this.selected_)) this.shadowRoot!.querySelector<HTMLDialogElement>('#profile-dialog')!.close();
  }
  private updateProfile_(key: string, value: string|number|boolean) {
    if (!this.selected_ || this.locked_()) return;
    this.selected_ = {...this.selected_, [key]: value};
  }
  private async saveDownloads_(event: Event) {
    event.preventDefault();
    if (this.downloads_ && await this.mutate_('saveDownloads', this.downloads_)) this.downloads_ = structuredClone(this.state_!.settings.downloads);
  }
  private number_(key: 'retries'|'backoffSeconds'|'maximumBackoffSeconds'|'idleTimeoutSeconds', label: string, minimum: number, maximum: number) {
    return html`<label>${label}<input type="number" min="${minimum}" max="${maximum}" required .value="${String(this.downloads_![key])}"
      @input="${(event: Event) => this.downloads_ = {...this.downloads_!, [key]: (event.target as HTMLInputElement).valueAsNumber}}"></label>`;
  }
  override render() {
    if (!this.state_ || !this.downloads_) return html`<p role="status">設定を読み込み中…</p><p role="alert">${this.message_}</p>`;
    const state = this.state_;
    const settings = this.downloads_;
    return html`
      <section class="section" aria-labelledby="vpn-title">
        <div class="row"><h2 id="vpn-title" class="grow">VPN</h2><cr-button @click="${() => this.edit_()}" ?disabled="${this.busy_}">追加</cr-button></div>
        <p role="status">${statuses[state.runtime.state] || state.runtime.state}</p>
        ${state.settings.profiles.length === 0 ? html`<p class="secondary">VPN プロファイルを追加してください。</p>` : ''}
        ${state.settings.profiles.map(profile => html`<div class="row">
          <div class="grow"><div>${profile.name}</div><div class="secondary">${profile.protocol === 'ikev2' ? 'IKEv2 / IPsec' : 'L2TP / IPsec'} · ${profile.server}</div></div>
          <div class="actions"><cr-button @click="${() => this.edit_(profile)}">${state.runtime.profileId === profile.id ? '設定を確認' : '編集'}</cr-button>
          <cr-button ?disabled="${this.busy_ || Boolean(state.runtime.profileId)}" @click="${() => this.mutate_('connect', {id: profile.id})}">接続</cr-button>
          <cr-button ?disabled="${this.busy_ || state.runtime.profileId === profile.id}" @click="${() => { if (confirm('このプロファイルを削除しますか？')) this.mutate_('removeProfile', {id: profile.id}); }}">削除</cr-button></div>
        </div>`)}
        <div class="actions"><cr-button ?disabled="${this.busy_ || !state.runtime.profileId}" @click="${() => this.mutate_('disconnect')}">切断</cr-button>
          <cr-button ?disabled="${this.busy_}" @click="${() => this.mutate_('disable')}">VPN を無効にする</cr-button></div>
        <p class="secondary">設定はすべてのタブに適用されます。OS の既定ルートは変更しません。</p>
      </section>
      <section class="section" aria-labelledby="download-title"><h2 id="download-title">詳細なダウンロード設定</h2>
        <form @submit="${this.saveDownloads_}"><div class="row"><div class="grow" id="discard-label">受信ファイルを破棄する（null モード）<p class="secondary">ダウンロード前に毎回確認します。ファイルを保存せず、ハッシュを計算できます。</p></div>
          <cr-toggle aria-labelledby="discard-label" .checked="${settings.discard}" @change="${(event: Event) => this.downloads_ = {...settings, discard: (event.target as HTMLInputElement).checked}}"></cr-toggle></div>
          <p>ハッシュ値（複数選択）</p><div class="hashes">${hashes.map(name => html`<label class="check"><input type="checkbox" .checked="${settings.algorithms.includes(name)}" @change="${(event: Event) => {
            const chosen = new Set(settings.algorithms);
            if ((event.target as HTMLInputElement).checked) chosen.add(name); else chosen.delete(name);
            this.downloads_ = {...settings, algorithms: [...chosen]};
          }}">${name}</label>`)}</div>
          <div class="form-grid">${this.number_('retries', '自動リトライ回数', 0, 100)}${this.number_('backoffSeconds', '初回バックオフ（秒）', 1, 3600)}
            ${this.number_('maximumBackoffSeconds', '最大バックオフ（秒）', 1, 86400)}${this.number_('idleTimeoutSeconds', '受信タイムアウト（秒）', 5, 86400)}
            <label>エラーファイル<select @change="${(event: Event) => this.downloads_ = {...settings, errorFile: (event.target as HTMLSelectElement).value}}"><option value="keep" ?selected="${settings.errorFile === 'keep'}">再開用に保持</option><option value="delete" ?selected="${settings.errorFile === 'delete'}">リトライ終了後に削除</option></select></label></div>
          <label class="check"><input type="checkbox" .checked="${settings.retryFromStart}" @change="${(event: Event) => this.downloads_ = {...settings, retryFromStart: (event.target as HTMLInputElement).checked}}">サーバーがレジューム非対応の場合は最初から再試行</label>
          <p class="secondary">バックオフは再試行ごとに2倍になります。破棄した内容は再利用できないため、null モードの再試行は先頭から行います。ハッシュ値はダウンロード一覧で確認できます。</p>
          <div class="actions"><button type="submit" ?disabled="${this.busy_}">ダウンロード設定を保存</button></div>
        </form>
      </section>
      <p id="message" role="status" aria-live="polite">${this.message_}</p>
      <dialog id="profile-dialog" aria-labelledby="profile-title" @close="${() => this.selected_ = null}">
        <form @submit="${this.saveProfile_}"><h2 id="profile-title">${this.locked_() ? 'VPN 設定の確認' : 'VPN プロファイル'}</h2>
          ${this.locked_() ? html`<p role="status">接続中のため設定は変更できません。</p>` : ''}
          <fieldset ?disabled="${this.locked_() || this.busy_}">${this.selected_ ? profileForm(this.selected_, (key, value) => this.updateProfile_(key, value)) : ''}</fieldset>
          <p role="alert">${this.message_}</p><div class="actions"><button type="button" @click="${() => this.shadowRoot!.querySelector<HTMLDialogElement>('#profile-dialog')!.close()}">閉じる</button><button type="submit" ?disabled="${this.locked_() || this.busy_}">保存</button></div>
        </form>
      </dialog>`;
  }
}
customElements.define(NullniumSettings.is, NullniumSettings);
