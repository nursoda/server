<?php

declare(strict_types=1);

/**
 * SPDX-FileCopyrightText: 2026 Nextcloud GmbH and Nextcloud contributors
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

namespace OC\Security\Bruteforce\Backend;

use OCP\Security\Bruteforce\BlockedSubnet;

/**
 * A backend that knows the subnets and actions of the stored attempts
 */
interface IListableBackend extends IBackend {
	/**
	 * Get the subnets with more than the given number of attempts for one action,
	 * the most recently active first
	 *
	 * @return list<BlockedSubnet>
	 */
	public function getSubnetsExceeding(int $maxAttempts, int $maxAgeTimestamp, int $limit, int $offset): array;
}
