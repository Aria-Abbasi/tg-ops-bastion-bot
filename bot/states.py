"""Finite state machine definitions."""

from aiogram.fsm.state import State, StatesGroup


class TotpFlow(StatesGroup):
    """Waiting for the operator to submit a six-digit code."""

    waiting_code = State()
