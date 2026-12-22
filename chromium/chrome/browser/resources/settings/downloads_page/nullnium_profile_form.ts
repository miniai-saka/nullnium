// Copyright (c) 2026 miniai-saka. Licensed under the MIT license.

export interface VpnProfile {
  id: string;
  name: string;
  protocol: 'ikev2'|'l2tp';
  server: string;
  endpointAddress: string;
  identity: string;
  identityKind: number;
  serverIdentity: string;
  userName: string;
  password?: string;
  psk?: string;
  cipher: string;
  integrity: string;
  dhGroup: number;
  mtu: number;
  dpdSeconds: number;
  childRekeySeconds: number;
  ikeRekeySeconds: number;
  autoReconnect: boolean;
  killSwitch: boolean;
  alwaysOn: boolean;
  startup: boolean;
  defaultRoute: boolean;
  includedNetworks: string;
  hasPsk?: boolean;
  hasPassword?: boolean;
}

export function newProfile(): VpnProfile {
  return {
    id: crypto.randomUUID(),
    name: '',
    protocol: 'ikev2',
    server: '',
    endpointAddress: '',
    identity: '',
    identityKind: 2,
    serverIdentity: '',
    userName: '',
    password: '',
    psk: '',
    cipher: 'aes128',
    integrity: 'sha1',
    dhGroup: 14,
    mtu: 1360,
    dpdSeconds: 30,
    childRekeySeconds: 3300,
    ikeRekeySeconds: 25200,
    autoReconnect: true,
    killSwitch: true,
    alwaysOn: false,
    startup: false,
    defaultRoute: true,
    includedNetworks: '',
  };
}
