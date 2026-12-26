<?php

declare(strict_types=1);

/**
 * SPDX-FileCopyrightText: 2026 Nextcloud GmbH and Nextcloud contributors
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

namespace OCP\Security\Bruteforce;

use OCP\AppFramework\Attribute\Consumable;

/**
 * A subnet that is currently blocked for one action
 *
 * @since 36.0.0
 */
#[Consumable(since: '36.0.0')]
final readonly class BlockedSubnet {
	/**
	 * @param string $subnet Subnet in CIDR notation, a single address for IPv4
	 * @param string $action The action the subnet is blocked for
	 * @param int $attempts Failed attempts in the last 30 minutes
	 * @param int $firstAttempt Unix timestamp of the first of these attempts
	 * @param int $lastAttempt Unix timestamp of the last of these attempts
	 * @since 36.0.0
	 */
	public function __construct(
		public string $subnet,
		public string $action,
		public int $attempts,
		public int $firstAttempt,
		public int $lastAttempt,
	) {
	}
}
