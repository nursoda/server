<?php

declare(strict_types=1);

/**
 * SPDX-FileCopyrightText: 2026 Nextcloud GmbH and Nextcloud contributors
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

namespace OC\Core\Command\Security;

use OC\Core\Command\Base;
use OCP\Security\Bruteforce\BlockedSubnet;
use OCP\Security\Bruteforce\IBlockedSubnets;
use Symfony\Component\Console\Input\InputInterface;
use Symfony\Component\Console\Input\InputOption;
use Symfony\Component\Console\Output\OutputInterface;

class BruteforceList extends Base {
	public function __construct(
		protected IBlockedSubnets $blockedSubnets,
	) {
		parent::__construct();
	}

	#[\Override]
	protected function configure(): void {
		parent::configure();
		$this
			->setName('security:bruteforce:list')
			->setDescription('List the IP addresses that are currently blocked by the brute force protection')
			->addOption(
				'limit',
				'l',
				InputOption::VALUE_REQUIRED,
				'Maximum number of entries to show',
				'100',
			)
			->addOption(
				'offset',
				'o',
				InputOption::VALUE_REQUIRED,
				'Number of entries to skip',
				'0',
			);
	}

	#[\Override]
	protected function execute(InputInterface $input, OutputInterface $output): int {
		$limit = filter_var($input->getOption('limit'), FILTER_VALIDATE_INT, ['options' => ['min_range' => 1]]);
		$offset = filter_var($input->getOption('offset'), FILTER_VALIDATE_INT, ['options' => ['min_range' => 0]]);
		if ($limit === false || $offset === false) {
			$output->writeln('<error>The limit must be a positive number and the offset must not be negative</error>');
			return self::FAILURE;
		}

		if (!$this->blockedSubnets->isAvailable()) {
			$output->writeln('<error>Blocked IP addresses cannot be listed while the brute force protection stores its attempts in Redis.</error>');
			$output->writeln('<error>Set "auth.bruteforce.protection.force.database" to true in config.php to store them in the database.</error>');
			return self::FAILURE;
		}

		$entries = array_map(static fn (BlockedSubnet $blocked): array => [
			'subnet' => $blocked->subnet,
			'action' => $blocked->action,
			'attempts' => $blocked->attempts,
			'first attempt' => date(\DateTimeInterface::ATOM, $blocked->firstAttempt),
			'last attempt' => date(\DateTimeInterface::ATOM, $blocked->lastAttempt),
		], $this->blockedSubnets->find($limit, $offset));

		if ($entries === [] && $input->getOption('output') === self::OUTPUT_FORMAT_PLAIN) {
			$output->writeln('No blocked IP addresses found');
			return self::SUCCESS;
		}

		$this->writeTableInOutputFormat($input, $output, $entries);
		return self::SUCCESS;
	}
}
