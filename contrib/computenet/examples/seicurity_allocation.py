# Copyright (c) 2026 The BTX developers. Distributed under the MIT license.
"""Optional external-application accounting illustration, never a BTX fee.

This module has no imports from native BTX, no wallet, no payment initiation,
and no dependency from the generic SDK or worker. It illustrates the supplied
Seicurity requirement using accepted customer minor units, not BTX leases.
Its use requires the application's own explicit customer contract.
"""
from dataclasses import dataclass


@dataclass(frozen=True)
class Allocation:
    accepted_customer_minor_units: int
    platform_minor_units: int
    suppliers_minor_units: int


def cumulative_allocation(accepted_minor_units: int) -> Allocation:
    if type(accepted_minor_units) is not int or not 0 <= accepted_minor_units <= (1 << 63) - 1:
        raise ValueError("bounded nonnegative accepted customer minor units required")
    platform = accepted_minor_units * 35 // 100
    return Allocation(accepted_minor_units, platform, accepted_minor_units - platform)


def delta(previous_accepted: int, current_accepted: int) -> Allocation:
    previous, current = cumulative_allocation(previous_accepted), cumulative_allocation(current_accepted)
    if current_accepted < previous_accepted:
        raise ValueError("accepted cumulative customer amount cannot roll back")
    return Allocation(current_accepted - previous_accepted,
                      current.platform_minor_units - previous.platform_minor_units,
                      current.suppliers_minor_units - previous.suppliers_minor_units)
