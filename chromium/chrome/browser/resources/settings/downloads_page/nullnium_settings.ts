// Copyright (c) 2026 miniai-saka. Licensed under the MIT license.

import 'chrome://resources/cr_elements/cr_button/cr_button.js';
import 'chrome://resources/cr_elements/cr_toggle/cr_toggle.js';

import type {CrToggleElement} from 'chrome://resources/cr_elements/cr_toggle/cr_toggle.js';
import {WebUiListenerMixinLit} from 'chrome://resources/cr_elements/web_ui_listener_mixin_lit.js';
import {sendWithPromise} from 'chrome://resources/js/cr.js';
import {CrLitElement} from 'chrome://resources/lit/v3_0/lit.rollup.js';

import type {VpnProfile} from './nullnium_profile_form.js';
import {newProfile} from './nullnium_profile_form.js';
import {getCss} from './nullnium_settings.css.js';
import {getHtml} from './nullnium_settings.html.js';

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

const HASH_ALGORITHMS = [
  'SHA-256', 'MD5', 'SHA-512', 'SHA-1', 'SHA-384', 'SHA3-224', 'SHA3-256',
  'SHA3-384', 'SHA3-512', 'BLAKE2b-512', 'BLAKE2s-256', 'BLAKE3-256',
  'CRC16-ARC', 'CRC16-CCITT-FALSE', 'CRC16-MODBUS', 'CRC16-X25', 'CRC32', 'CRC32C',
];

const STATUS_LABELS: Record<string, string> = {
  ready: '準備完了',
  disconnected: 'VPN 未接続',
  connecting: '接続中',
  connected: '接続済み',
  retrying: '再接続を待機中',
  blocked: '通信を遮断中',
  error: '接続に失敗しました · 通信は遮断されています',
  helper_failed: '通信機能が終了しました · ブラウザーを再起動してください',
};

function defaultDownloads(): Downloads {
  return {
    discard: false,
    algorithms: ['SHA-256'],
    retries: 5,
    backoffSeconds: 2,
    maximumBackoffSeconds: 60,
    idleTimeoutSeconds: 120,
    retryFromStart: true,
    errorFile: 'keep',
  };
}

export interface NullniumSettingsElement {
  $: {profileDialog: HTMLDialogElement};
}

export class NullniumSettingsElement extends WebUiListenerMixinLit(CrLitElement) {
  static get is() {
    return 'nullnium-settings';
  }

  static override get styles() {
    return getCss();
  }

  override render() {
    return getHtml.bind(this)();
  }

  static override get properties() {
    return {
      state_: {type: Object},
      downloads_: {type: Object},
      selected_: {type: Object},
      message_: {type: String},
      busy_: {type: Boolean},
      loaded_: {type: Boolean},
    };
  }

  protected accessor state_: State = {
    settings: {profiles: [], downloads: defaultDownloads()},
    runtime: {state: 'blocked'},
  };
  protected accessor downloads_: Downloads = defaultDownloads();
  protected accessor selected_: VpnProfile = newProfile();
  protected accessor message_: string = '';
  protected accessor busy_: boolean = false;
  protected accessor loaded_: boolean = false;

  override firstUpdated() {
    this.addWebUiListener(
        'nullnium-state-changed', this.acceptState_.bind(this));
    sendWithPromise<State>('getNullniumState')
        .then(state => this.acceptState_(state))
        .catch(() => {
          this.message_ = '設定を読み込めませんでした。ページを開き直してください。';
        });
  }

  private acceptState_(state: State) {
    this.state_ = state;
    if (!this.loaded_) {
      this.downloads_ = structuredClone(state.settings.downloads);
    }
    this.loaded_ = true;
  }

  private async mutate_(action: string, payload: object = {}): Promise<boolean> {
    this.busy_ = true;
    try {
      const result = await sendWithPromise<{error: string, state: State}>(
          'mutateNullnium', action, payload);
      this.acceptState_(result.state);
      this.message_ = result.error || '保存しました';
      return !result.error;
    } catch {
      this.message_ = '操作に失敗しました。';
      return false;
    } finally {
      this.busy_ = false;
    }
  }

  protected getStatusLabel_(): string {
    return STATUS_LABELS[this.state_.runtime.state] || this.state_.runtime.state;
  }

  protected getHashAlgorithms_(): string[] {
    return HASH_ALGORITHMS;
  }

  protected hasActiveProfile_(): boolean {
    return Boolean(this.state_.runtime.profileId);
  }

  protected isProfileActive_(id: string): boolean {
    return this.state_.runtime.profileId === id;
  }

  protected isProfileLocked_(): boolean {
    return this.isProfileActive_(this.selected_.id);
  }

  private profileForEvent_(event: Event): VpnProfile|undefined {
    const id = (event.currentTarget as HTMLElement).dataset['id'];
    return this.state_.settings.profiles.find(profile => profile.id === id);
  }

  private async editProfile_(profile?: VpnProfile) {
    this.message_ = '';
    this.selected_ = profile ?
        {...newProfile(), ...structuredClone(profile), psk: '', password: ''} :
        newProfile();
    await this.updateComplete;
    this.$.profileDialog.showModal();
  }

  protected async onAddProfileClick_() {
    await this.editProfile_();
  }

  protected async onEditProfileClick_(event: Event) {
    const profile = this.profileForEvent_(event);
    if (profile) {
      await this.editProfile_(profile);
    }
  }

  protected async onConnectProfileClick_(event: Event) {
    const profile = this.profileForEvent_(event);
    if (profile && !this.busy_ && !this.hasActiveProfile_()) {
      await this.mutate_('connect', {id: profile.id});
    }
  }

  protected async onRemoveProfileClick_(event: Event) {
    const profile = this.profileForEvent_(event);
    if (profile && !this.busy_ && !this.isProfileActive_(profile.id) &&
        confirm('このプロファイルを削除しますか？')) {
      await this.mutate_('removeProfile', {id: profile.id});
    }
  }

  protected async onDisconnectClick_() {
    await this.mutate_('disconnect');
  }

  protected async onDisableClick_() {
    await this.mutate_('disable');
  }

  protected async onProfileSubmit_(event: Event) {
    event.preventDefault();
    if (this.isProfileLocked_() || this.busy_) {
      return;
    }
    if (await this.mutate_('saveProfile', this.selected_)) {
      this.$.profileDialog.close();
    }
  }

  protected onProfileCloseClick_() {
    this.$.profileDialog.close();
  }

  protected onProfileDialogClose_() {
    this.selected_ = newProfile();
  }

  private updateProfile_(key: string|undefined, value: string|number|boolean) {
    if (!key || key === 'id' || !Object.hasOwn(this.selected_, key) ||
        this.isProfileLocked_() || this.busy_) {
      return;
    }
    this.selected_ = {...this.selected_, [key]: value};
  }

  protected onProfileTextInput_(event: Event) {
    const input = event.currentTarget as HTMLInputElement;
    this.updateProfile_(input.dataset['field'], input.value);
  }

  protected onProfileNumberInput_(event: Event) {
    const input = event.currentTarget as HTMLInputElement;
    this.updateProfile_(input.dataset['field'], input.valueAsNumber);
  }

  protected onProfileSelectChange_(event: Event) {
    const select = event.currentTarget as HTMLSelectElement;
    const key = select.dataset['field'];
    const numeric = key === 'identityKind' || key === 'dhGroup';
    this.updateProfile_(key, numeric ? Number(select.value) : select.value);
  }

  protected onProfileToggleChange_(event: Event) {
    const input = event.currentTarget as HTMLInputElement;
    this.updateProfile_(input.dataset['field'], input.checked);
  }

  protected async onDownloadsSubmit_(event: Event) {
    event.preventDefault();
    if (!this.busy_ && await this.mutate_('saveDownloads', this.downloads_)) {
      this.downloads_ = structuredClone(this.state_.settings.downloads);
    }
  }

  protected onDiscardChange_(event: Event) {
    const toggle = event.currentTarget as CrToggleElement;
    this.downloads_ = {...this.downloads_, discard: toggle.checked};
  }

  protected onHashChange_(event: Event) {
    const input = event.currentTarget as HTMLInputElement;
    const name = input.dataset['algorithm'];
    if (!name || !HASH_ALGORITHMS.includes(name)) {
      return;
    }
    const chosen = new Set(this.downloads_.algorithms);
    if (input.checked) {
      chosen.add(name);
    } else {
      chosen.delete(name);
    }
    this.downloads_ = {...this.downloads_, algorithms: [...chosen]};
  }

  protected onDownloadNumberInput_(event: Event) {
    const input = event.currentTarget as HTMLInputElement;
    const key = input.dataset['field'];
    switch (key) {
      case 'retries':
      case 'backoffSeconds':
      case 'maximumBackoffSeconds':
      case 'idleTimeoutSeconds':
        this.downloads_ = {...this.downloads_, [key]: input.valueAsNumber};
        break;
    }
  }

  protected onErrorFileChange_(event: Event) {
    const select = event.currentTarget as HTMLSelectElement;
    this.downloads_ = {...this.downloads_, errorFile: select.value};
  }

  protected onRetryFromStartChange_(event: Event) {
    const input = event.currentTarget as HTMLInputElement;
    this.downloads_ = {...this.downloads_, retryFromStart: input.checked};
  }
}

declare global {
  interface HTMLElementTagNameMap {
    'nullnium-settings': NullniumSettingsElement;
  }
}

customElements.define(NullniumSettingsElement.is, NullniumSettingsElement);
