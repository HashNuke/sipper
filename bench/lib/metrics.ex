defmodule SipperBench.Metrics do
  @moduledoc false
  @typep hist :: %{
           max: non_neg_integer(),
           count: pos_integer(),
           bins: %{integer() => pos_integer()}
         }
  @type t :: %{atom() => hist()}

  @spec record(t(), atom(), non_neg_integer()) :: t()
  def record(metrics, name, ms) do
    bucket = min(ms, 5001)

    Map.update(metrics, name, %{max: ms, count: 1, bins: %{bucket => 1}}, fn h ->
      %{
        h
        | max: max(ms, h.max),
          count: h.count + 1,
          bins: Map.update(h.bins, bucket, 1, &(&1 + 1))
      }
    end)
  end

  @spec summary(t()) :: %{atom() => map()}
  def summary(metrics) do
    Map.new(metrics, fn {name, h} ->
      bins = Enum.sort(h.bins)

      over =
        for {ms, n} <- bins, ms > 500, reduce: 0 do
          sum -> sum + n
        end

      values =
        for {p, q, minimum} <- [
              {:p50, 500, 1},
              {:p95, 950, 200},
              {:p99, 990, 1000},
              {:p999, 999, 10_000}
            ],
            into: %{} do
          {p, if(h.count >= minimum, do: quantile(bins, div(q * h.count + 999, 1000)))}
        end

      {name, Map.merge(values, %{max: h.max, count: h.count, over500: over})}
    end)
  end

  @spec quantile([{integer(), pos_integer()}], pos_integer()) :: integer() | :over_5000
  defp quantile([{ms, n} | _], k) when n >= k, do: if(ms == 5001, do: :over_5000, else: ms)
  defp quantile([{_, n} | rest], k), do: quantile(rest, k - n)
end
