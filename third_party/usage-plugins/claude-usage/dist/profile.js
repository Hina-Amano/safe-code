// The credentials file only carries internal plan codes (`max`,
// `default_claude_max_20x`), which Anthropic keeps when it renames plans.
// The marketing name ("Ultra") is only on the OAuth profile endpoint, so it is
// fetched separately and cached for a long time: plans rarely change.
/** How long a plan name is reused for the same access token. */
export const PROFILE_CACHE_MS = 60 * 60000;
/** How soon a failed profile fetch is retried. */
export const PROFILE_RETRY_MS = 5 * 60000;
/** `organization.plan_display_name` from the profile response, or null. */
export function parsePlanName(profile) {
    const name = profile?.organization?.plan_display_name;
    return typeof name === 'string' && name.trim() !== '' ? name.trim() : null;
}
/**
 * Caches the plan display name. Never throws: on failure it keeps the last
 * known name (or null), so the badge falls back to the raw plan codes.
 */
export class PlanNameCache {
    constructor(fetchProfile, now = Date.now) {
        this.fetchProfile = fetchProfile;
        this.now = now;
        this.name = null;
        this.token = null;
        this.nextAllowedAt = 0;
        this.inflight = null;
    }
    async get(accessToken) {
        // A new token means a token refresh or a fresh login (maybe a new plan).
        if (!this.inflight && (accessToken !== this.token || this.now() >= this.nextAllowedAt)) {
            this.inflight = this.refresh(accessToken).finally(() => { this.inflight = null; });
        }
        await this.inflight;
        return this.name;
    }
    async refresh(accessToken) {
        const now = this.now();
        this.token = accessToken;
        let name = null;
        try {
            name = parsePlanName(await this.fetchProfile(accessToken));
        }
        catch {
            // Cosmetic only: fall through and retry later.
        }
        if (name)
            this.name = name;
        this.nextAllowedAt = now + (name ? PROFILE_CACHE_MS : PROFILE_RETRY_MS);
    }
}
