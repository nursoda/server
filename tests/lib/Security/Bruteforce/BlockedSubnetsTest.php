<?php

declare(strict_types=1);

/**
 * SPDX-FileCopyrightText: 2026 Nextcloud GmbH and Nextcloud contributors
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

namespace Test\Security\Bruteforce;

use OC\Security\Bruteforce\Backend\IBackend;
use OC\Security\Bruteforce\Backend\IListableBackend;
use OC\Security\Bruteforce\BlockedSubnets;
use OCP\AppFramework\Utility\ITimeFactory;
use OCP\IConfig;
use OCP\Security\Bruteforce\BlockedSubnet;
use OCP\Security\Bruteforce\IThrottler;
use Test\TestCase;

class BlockedSubnetsTest extends TestCase {
	private function getInstance(IBackend $backend): BlockedSubnets {
		$config = $this->createMock(IConfig::class);
		$config->method('getSystemValueInt')
			->with('auth.bruteforce.max-attempts', IThrottler::MAX_ATTEMPTS)
			->willReturn(7);
		$timeFactory = $this->createMock(ITimeFactory::class);
		$timeFactory->method('getTime')->willReturn(10000);

		return new BlockedSubnets($backend, $config, $timeFactory);
	}

	public function testFind(): void {
		$blocked = [new BlockedSubnet('10.0.0.1/32', 'login', 8, 9000, 9500)];
		$backend = $this->createMock(IListableBackend::class);
		$backend->expects($this->once())
			->method('getSubnetsExceeding')
			->with(7, 8200, 5, 10)
			->willReturn($blocked);
		$blockedSubnets = $this->getInstance($backend);

		$this->assertTrue($blockedSubnets->isAvailable());
		$this->assertSame($blocked, $blockedSubnets->find(5, 10));
	}

	public function testNotAvailable(): void {
		$blockedSubnets = $this->getInstance($this->createMock(IBackend::class));

		$this->assertFalse($blockedSubnets->isAvailable());
		$this->expectException(\RuntimeException::class);
		$blockedSubnets->find();
	}
}
