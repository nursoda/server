<?php

declare(strict_types=1);

/**
 * SPDX-FileCopyrightText: 2026 Nextcloud GmbH and Nextcloud contributors
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

namespace OC\Security\Bruteforce;

use OC\Security\Bruteforce\Backend\IBackend;
use OC\Security\Bruteforce\Backend\IListableBackend;
use OCP\AppFramework\Utility\ITimeFactory;
use OCP\IConfig;
use OCP\Security\Bruteforce\IBlockedSubnets;
use OCP\Security\Bruteforce\IThrottler;

class BlockedSubnets implements IBlockedSubnets {
	public function __construct(
		private readonly IBackend $backend,
		private readonly IConfig $config,
		private readonly ITimeFactory $timeFactory,
	) {
	}

	#[\Override]
	public function isAvailable(): bool {
		return $this->backend instanceof IListableBackend;
	}

	#[\Override]
	public function find(int $limit = 100, int $offset = 0): array {
		if (!$this->backend instanceof IListableBackend) {
			throw new \RuntimeException('The storage of the brute force protection cannot list subnets');
		}

		return $this->backend->getSubnetsExceeding(
			$this->config->getSystemValueInt('auth.bruteforce.max-attempts', IThrottler::MAX_ATTEMPTS),
			(int)($this->timeFactory->getTime() - 3600 * Throttler::BLOCK_PERIOD_HOURS),
			$limit,
			$offset,
		);
	}
}
