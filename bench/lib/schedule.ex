defmodule SipperBench.Schedule do
  @moduledoc false

  @spec due(integer(), non_neg_integer(), pos_integer(), pos_integer()) ::
          {:send, non_neg_integer()} | {:skip, pos_integer()} | {:wait, pos_integer()}
  def due(elapsed, slot, rate, count) do
    target = div(slot * 1000, rate)
    current = min(count, div((max(elapsed, 0) + 1) * rate - 1, 1000))

    cond do
      elapsed < target -> {:wait, target - elapsed}
      slot < current -> {:skip, current - slot}
      true -> {:send, target}
    end
  end
end
