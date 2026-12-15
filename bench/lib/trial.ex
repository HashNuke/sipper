defmodule SipperBench.Trial do
  @moduledoc false
  @type window :: :warm | :first | :last | :middle | :drain
  @spec window(integer(), pos_integer()) :: window()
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

  @type action :: :drain | {:skip | :wait | :send | :reject, non_neg_integer()}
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
end
