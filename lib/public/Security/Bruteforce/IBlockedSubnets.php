<?php

declare(strict_types=1);

/**
 * SPDX-FileCopyrightText: 2026 Nextcloud GmbH and Nextcloud contributors
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

namespace OCP\Security\Bruteforce;

use OCP\AppFramework\Attribute\Consumable;

/**
 * Lists the subnets that the brute force protection currently blocks
 *
 * @since 36.0.0
 */
#[Consumable(since: '36.0.0')]
interface IBlockedSubnets {
	/**
	 * Whether the configured storage of the brute force protection can list subnets
	 *
	 * Redis cannot, unless `auth.bruteforce.protection.force.database` is enabled.
	 *
	 * @since 36.0.0
	 */
	public function isAvailable(): bool;

	/**
	 * Get the blocked subnets, the most recently active first
	 *
	 * A subnet that is blocked for several actions is returned once per action.
	 * Addresses that were allow-listed only after their attempts are still included
	 * until those attempts are older than 30 minutes.
	 *
	 * @return list<BlockedSubnet>
	 * @throws \RuntimeException when the list is not available, see {@see isAvailable()}
	 * @since 36.0.0
	 */
	public function find(int $limit = 100, int $offset = 0): array;
}
