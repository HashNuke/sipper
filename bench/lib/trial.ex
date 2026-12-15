defmodule SipperBench.Trial do
  @moduledoc false
  @spec prefix() :: binary()
  def prefix, do: "b" <> Base.encode16(:crypto.strong_rand_bytes(6), case: :lower)

  @spec token(binary(), non_neg_integer()) :: binary()
  def token(prefix, slot), do: "#{prefix}-#{slot}"

  @type window :: :warm | :first | :last | :middle | :drain
  @spec window(integer(), pos_integer()) :: window()
  def window(ms, 1800) when ms < 300_000, do: :first
  def window(ms, 1800) when ms < 1_500_000, do: :middle
  def window(ms, 1800) when ms < 1_800_000, do: :last

  def window(ms, duration) do
    cond do
      ms >= duration * 1000 -> :drain
      ms < 60_000 -> :warm
      ms < 90_000 -> :first
      ms >= (duration - 30) * 1000 -> :last
      true -> :middle
    end
  end

  @type t :: %{
          profile: binary(),
          rate: pos_integer(),
          duration: pos_integer(),
          total: non_neg_integer(),
          cap: pos_integer()
        }
  @spec new(binary(), pos_integer(), pos_integer()) :: t()
  def new(profile, 1, 180) when profile in ["rate_stall", "rate_delay"],
    do: %{new("outbound", 1, 180) | profile: profile}

  def new(profile, rate, duration)
      when profile in ["outbound", "peer", "driver", "idle"] and rate in 1..100 and
             duration in [10, 180, 1800] do
    %{
      profile: profile,
      rate: rate,
      duration: duration,
      total: if(profile == "idle", do: 0, else: rate * duration),
      cap: 256
    }
  end

  def new(_, _, _), do: raise(ArgumentError, "unsupported trial")

  @type action :: :drain | {:skip | :wait | :send, non_neg_integer()} | {:reject, 1}
  @spec plan(integer(), non_neg_integer(), non_neg_integer(), t()) :: action()
  def plan(_, slot, _, %{total: total}) when slot >= total, do: :drain

  def plan(elapsed, slot, active, t) do
    case SipperBench.Schedule.due(elapsed, slot, t.rate, t.total) do
      {:send, _} when active >= t.cap -> {:reject, 1}
      action -> action
    end
  end

  @spec timeout(t()) :: 300 | 2100
  def timeout(%{duration: 1800}), do: 2100
  def timeout(_), do: 300

  @type deadlines :: %{
          terminal: integer(),
          peer: integer(),
          retirement: integer(),
          close: integer(),
          limit: integer()
        }
  @spec deadlines(integer()) :: deadlines()
  def deadlines(end_time) do
    %{
      terminal: end_time + 41_000,
      peer: end_time + 47_000,
      retirement: end_time + 81_000,
      close: end_time + 86_000,
      limit: end_time + 90_000
    }
  end
end
