// What an app tells this package about itself.
//
// Shared arithmetic, encoding and wallet behavior use these app settings.

export interface WalletNetwork {
  readonly chainName: string
  readonly rpcUrl: string
  readonly blockExplorerUrl?: string
}

export interface WebConfig {
  /**
   * What a formatter prints when it has nothing to print.
   *
   * The explorer uses `-`, because a dash in a table says "not known". A swap
   * interface uses `0`, because a dash in an amount field reads as a broken
   * input. Both are right for their app, which is exactly why it is a setting
   * and not a constant.
   */
  empty: string
  /** Where this app lives, for its client-side explorer links. */
  appUrl: () => string
  /** The JSON-RPC this app reads through. */
  rpcUrl: () => string
  /** A chain id's display name in the app. */
  chainName: (chainId: number) => string
  /** Independently reviewed network metadata for wallet registration, keyed by chain ID. */
  walletNetworks: Readonly<Partial<Record<number, WalletNetwork>>>
}

const state: WebConfig = {
  empty: '-',
  appUrl: () => (typeof location === 'undefined' ? '' : location.origin + location.pathname),
  rpcUrl: () => '',
  chainName: chainId => `ZVM ${chainId}`,
  walletNetworks: {},
}

export const config: Readonly<WebConfig> = state

/** Called once, before anything else. Partial: unset keys keep their default. */
export function configure(partial: Partial<WebConfig>): void {
  Object.assign(state, partial)
}

/** The configured placeholder, or an override at the call site. */
export const empty = (override?: string) => override ?? state.empty
