<?php

declare(strict_types=1);

/**
 * SPDX-FileCopyrightText: 2026 Nextcloud GmbH and Nextcloud contributors
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

namespace Test\Security\Bruteforce\Backend;

use OC\Security\Bruteforce\Backend\DatabaseBackend;
use OCP\IDBConnection;
use OCP\Security\Bruteforce\BlockedSubnet;
use OCP\Server;
use PHPUnit\Framework\Attributes\Group;
use Psr\Log\NullLogger;
use Test\TestCase;

#[Group('DB')]
class DatabaseBackendTest extends TestCase {
	private DatabaseBackend $backend;

	#[\Override]
	protected function setUp(): void {
		parent::setUp();

		$this->backend = new DatabaseBackend(Server::get(IDBConnection::class), new NullLogger());
		$this->clearAttempts();
	}

	#[\Override]
	protected function tearDown(): void {
		$this->clearAttempts();
		parent::tearDown();
	}

	private function clearAttempts(): void {
		Server::get(IDBConnection::class)->getQueryBuilder()->delete('bruteforce_attempts')->executeStatement();
	}

	private function register(string $ip, string $action, int ...$timestamps): void {
		foreach ($timestamps as $timestamp) {
			$this->backend->registerAttempt($ip, $ip . '/32', $timestamp, $action);
		}
	}

	public function testGetSubnetsExceeding(): void {
		$this->register('10.0.0.1', 'login', 101, 105, 103);
		$this->register('10.0.0.1', 'sudo', 110, 111, 112);
		$this->register('10.0.0.2', 'login', 120, 121);
		$this->register('10.0.0.3', 'login', 99, 100, 130, 131);
		$this->register('10.0.0.4', 'login', 101, 102);
		$this->register('10.0.0.4', 'sudo', 103, 104);

		$sudo = new BlockedSubnet('10.0.0.1/32', 'sudo', 3, 110, 112);
		$login = new BlockedSubnet('10.0.0.1/32', 'login', 3, 101, 105);
		$this->assertEquals([$sudo, $login], $this->backend->getSubnetsExceeding(2, 100, 10, 0));
		$this->assertEquals([$sudo], $this->backend->getSubnetsExceeding(2, 100, 1, 0));
		$this->assertEquals([$login], $this->backend->getSubnetsExceeding(2, 100, 1, 1));
	}
}
