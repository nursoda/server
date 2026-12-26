<?php

declare(strict_types=1);

/**
 * SPDX-FileCopyrightText: 2026 Nextcloud GmbH and Nextcloud contributors
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

namespace Tests\Core\Command\Security;

use OC\Core\Command\Security\BruteforceList;
use OCP\Security\Bruteforce\BlockedSubnet;
use OCP\Security\Bruteforce\IBlockedSubnets;
use PHPUnit\Framework\Attributes\TestWith;
use PHPUnit\Framework\MockObject\MockObject;
use Symfony\Component\Console\Tester\CommandTester;
use Test\TestCase;

class BruteforceListTest extends TestCase {
	private IBlockedSubnets&MockObject $blockedSubnets;
	private CommandTester $tester;

	#[\Override]
	protected function setUp(): void {
		parent::setUp();

		$this->blockedSubnets = $this->createMock(IBlockedSubnets::class);
		$this->tester = new CommandTester(new BruteforceList($this->blockedSubnets));
	}

	public function testList(): void {
		$this->blockedSubnets->method('isAvailable')->willReturn(true);
		$this->blockedSubnets->expects($this->once())
			->method('find')
			->with(5, 10)
			->willReturn([new BlockedSubnet('10.0.0.1/32', 'login', 11, 1000, 2000)]);

		$this->assertSame(0, $this->tester->execute(['--limit' => '5', '--offset' => '10', '--output' => 'json']));
		$this->assertSame([[
			'subnet' => '10.0.0.1/32',
			'action' => 'login',
			'attempts' => 11,
			'first attempt' => date(\DateTimeInterface::ATOM, 1000),
			'last attempt' => date(\DateTimeInterface::ATOM, 2000),
		]], json_decode($this->tester->getDisplay(), true));
	}

	#[TestWith(['plain', 'No blocked IP addresses found'])]
	#[TestWith(['json', '[]'])]
	public function testNothingBlocked(string $format, string $expected): void {
		$this->blockedSubnets->method('isAvailable')->willReturn(true);
		$this->blockedSubnets->method('find')->willReturn([]);

		$this->assertSame(0, $this->tester->execute(['--output' => $format]));
		$this->assertSame($expected, trim($this->tester->getDisplay()));
	}

	public function testNotAvailable(): void {
		$this->blockedSubnets->method('isAvailable')->willReturn(false);
		$this->blockedSubnets->expects($this->never())->method('find');

		$this->assertSame(1, $this->tester->execute([]));
		$this->assertStringContainsString('auth.bruteforce.protection.force.database', $this->tester->getDisplay());
	}

	#[TestWith([['--limit' => '0']])]
	#[TestWith([['--limit' => 'ten']])]
	#[TestWith([['--offset' => '-1']])]
	public function testInvalidOptions(array $options): void {
		$this->blockedSubnets->expects($this->never())->method('find');

		$this->assertSame(1, $this->tester->execute($options));
	}
}
