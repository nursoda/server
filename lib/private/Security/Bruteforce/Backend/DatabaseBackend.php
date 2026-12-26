<?php

declare(strict_types=1);

/**
 * SPDX-FileCopyrightText: 2023 Nextcloud GmbH and Nextcloud contributors
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

namespace OC\Security\Bruteforce\Backend;

use OCP\DB\QueryBuilder\IQueryBuilder;
use OCP\IDBConnection;
use OCP\Security\Bruteforce\BlockedSubnet;
use Psr\Log\LoggerInterface;

class DatabaseBackend implements IListableBackend {
	private const string TABLE_NAME = 'bruteforce_attempts';

	public function __construct(
		private IDBConnection $db,
		private readonly LoggerInterface $logger,
	) {
	}

	/**
	 * {@inheritDoc}
	 */
	#[\Override]
	public function getAttempts(
		string $ipSubnet,
		int $maxAgeTimestamp,
		?string $action = null,
		?array $metadata = null,
	): int {
		$query = $this->db->getQueryBuilder();
		$query->select($query->func()->count('*', 'attempts'))
			->from(self::TABLE_NAME)
			->where($query->expr()->gt('occurred', $query->createNamedParameter($maxAgeTimestamp)))
			->andWhere($query->expr()->eq('subnet', $query->createNamedParameter($ipSubnet)));

		if ($action !== null) {
			$query->andWhere($query->expr()->eq('action', $query->createNamedParameter($action)));

			if ($metadata !== null) {
				$trimmedMetaData = $this->hashMetaData($metadata);
				$query->andWhere($query->expr()->eq('metadata', $query->createNamedParameter($trimmedMetaData)));
			}
		}

		$result = $query->executeQuery();
		$row = $result->fetchAssociative();
		$result->closeCursor();

		return (int)$row['attempts'];
	}

	/**
	 * {@inheritDoc}
	 */
	#[\Override]
	public function resetAttempts(
		string $ipSubnet,
		?string $action = null,
		?array $metadata = null,
	): void {
		$query = $this->db->getQueryBuilder();
		$query->delete(self::TABLE_NAME)
			->where($query->expr()->eq('subnet', $query->createNamedParameter($ipSubnet)));

		if ($action !== null) {
			$query->andWhere($query->expr()->eq('action', $query->createNamedParameter($action)));

			if ($metadata !== null) {
				$trimmedMetaData = $this->hashMetaData($metadata);
				$query->andWhere($query->expr()->eq('metadata', $query->createNamedParameter($trimmedMetaData)));
			}
		}

		$query->executeStatement();
	}

	/**
	 * {@inheritDoc}
	 */
	#[\Override]
	public function registerAttempt(
		string $ip,
		string $ipSubnet,
		int $timestamp,
		string $action,
		array $metadata = [],
	): void {
		$values = [
			'ip' => $ip,
			'subnet' => $ipSubnet,
			'action' => $action,
			'metadata' => $metadata,
			'occurred' => $timestamp,
		];

		$qb = $this->db->getQueryBuilder();
		$qb->insert(self::TABLE_NAME);
		foreach ($values as $column => $value) {
			if ($column === 'metadata') {
				$value = $this->hashMetaData($value);
			}
			$qb->setValue($column, $qb->createNamedParameter($value));
		}
		$qb->executeStatement();
	}

	/**
	 * {@inheritDoc}
	 */
	#[\Override]
	public function getSubnetsExceeding(int $maxAttempts, int $maxAgeTimestamp, int $limit, int $offset): array {
		$query = $this->db->getQueryBuilder();
		$query->select('subnet', 'action')
			->selectAlias($query->func()->count('*'), 'attempts')
			->selectAlias($query->func()->min('occurred'), 'first_attempt')
			->selectAlias($query->func()->max('occurred'), 'last_attempt')
			->from(self::TABLE_NAME)
			->where($query->expr()->gt('occurred', $query->createNamedParameter($maxAgeTimestamp, IQueryBuilder::PARAM_INT)))
			->groupBy('subnet', 'action')
			->having($query->expr()->gt($query->func()->count('*'), $query->createNamedParameter($maxAttempts, IQueryBuilder::PARAM_INT)))
			->orderBy('last_attempt', 'DESC')
			->addOrderBy('subnet')
			->addOrderBy('action')
			->setMaxResults($limit)
			->setFirstResult($offset);

		$result = $query->executeQuery();
		$rows = $result->fetchAllAssociative();
		$result->closeCursor();

		return array_map(static fn (array $row): BlockedSubnet => new BlockedSubnet(
			$row['subnet'],
			$row['action'],
			(int)$row['attempts'],
			(int)$row['first_attempt'],
			(int)$row['last_attempt'],
		), $rows);
	}

	private function hashMetaData(array $metadata): string {
		try {
			$data = json_encode($metadata, JSON_THROW_ON_ERROR);
		} catch (\JsonException $e) {
			$this->logger->info('Invalid metadata passed to bruteforce backend', ['exception' => $e]);
			$data = 'INVALID';
		}
		return \hash('sha1', $data);
	}
}
