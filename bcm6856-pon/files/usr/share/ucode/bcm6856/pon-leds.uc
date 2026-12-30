#!/usr/bin/ucode
/* SPDX-License-Identifier: GPL-2.0-or-later */
/*
 * Broadcom BCM685xx PON & LOS LED controller.
 * Drives board PON/LINE and LOS/ALARM LEDs from live
 * /sys/kernel/bcm6856_pon telemetry and UCI state.
 */
'use strict';

import * as pon from 'bcm6856.pon';

let mode = ARGV[0] || '--once';

if (mode == '--daemon' || mode == '-d') {
	let interval = ARGV[1] ? int(ARGV[1]) : 1000;
	if (!interval || interval < 250)
		interval = 1000;
	let cache = { pon: null, los: null };
	while (true) {
		pon.sync_leds(cache);
		sleep(interval);
	}
} else {
	let res = pon.sync_leds(null);
	if (mode == '--json')
		print(sprintf('%J\n', res));
	exit(res.ok ? 0 : 1);
}
