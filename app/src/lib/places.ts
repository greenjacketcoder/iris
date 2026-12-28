// where saved traffic went: a country, or the network scope of a local address

/// a place's busiest apps and hosts, then one line without either for its rest
export interface PlaceUsage {
  place: string | null;
  app: string;
  host: string;
  bytes: { sent: number; recv: number };
}

export const thisPc = "This PC";
export const localNetwork = "Local network";
export const localScopes: Record<string, string> = {
  Loopback: thisPc,
  "Private network": localNetwork,
  "Link-local": localNetwork,
  Multicast: localNetwork,
};
