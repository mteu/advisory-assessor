<?php

declare(strict_types=1);

/*
 * This file is part of the library "mteu/advisory-assessor".
 *
 * Copyright (c) 2026 Martin Adler <mteu@mailbox.org>
 *
 * For the full copyright and license information, please read the
 * LICENSE.md file that was distributed with this source code.
 */

namespace mteu\AdvisoryAssessor\CycloneDx;

use mteu\AdvisoryAssessor\Assessment\Assessment;

/**
 * The assessments had expired by the time they were to be written. CycloneDX
 * carries no expiry, so a reader would take them as current claims, and
 * reading them back would give them a fresh lifetime. Leave them out first.
 */
final class ExpiredAssessments extends \Exception
{
    /**
     * @param list<Assessment> $assessments
     */
    public function __construct(
        public readonly array $assessments,
        public readonly \DateTimeImmutable $writtenAt,
    ) {
        parent::__construct(sprintf(
            '%d assessment(s) had expired by %s, when they were to be written.',
            count($assessments),
            $writtenAt->format(\DateTimeInterface::ATOM),
        ));
    }
}
