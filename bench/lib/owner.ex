defmodule SipperBench.Owner do
  @moduledoc false

  alias SipperBench.Sample

  @type stage :: :submitted | :admitted | :connected
  @type result ::
          {:ok, Sample.reading()}
          | {:error, atom()}
          | {:failed | :censored, stage(), atom()}

  @spec call(pid(), binary(), integer(), integer()) :: result()
  def call(account, token, due, expires),
    do: call(account, token, due, expires, fn -> Process.sleep(2000) end)

  @type hold :: (-> :ok)
  @type schedule :: {integer(), integer(), hold()}
  @spec call(pid(), binary(), integer(), integer(), hold()) :: result()
  def call(account, token, due, expires, hold) do
    uri = "sip:#{token}@127.0.0.1:5068"
    start = now()

    if start < expires do
      case Sipper.call(account, uri, offer: "v=0\r\ns=offer\r\n", setup_timeout: 5000) do
        {:ok, call} ->
          times = %{lag: start - due, admission: now() - start}
          await(call, token, times, {due, start + 5500, hold}, false)

        {:error, %Sipper.Error{kind: kind}} ->
          {:error, kind}
      end
    else
      {:error, :expired_slot}
    end
  end

  @spec await(Sipper.Call.t(), binary(), Sample.reading(), schedule(), boolean()) ::
          result()
  defp await(call, token, times, {due, deadline, hold} = schedule, answered) do
    answer = "v=0\r\ns=#{token}\r\n"

    receive do
      {:sipper_call, ^call, {:progress, _, 100}} ->
        await(call, token, times, schedule, answered)

      {:sipper_call, ^call, {:progress, _, _}} ->
        {:censored, :admitted, :unexpected_provisional}

      {:sipper_call, ^call, {:answer, ^token, _, :final, {"application/sdp", ^answer}}}
      when not answered ->
        await(call, token, times, schedule, true)

      {:sipper_call, ^call, {:connected, ^token}} when answered ->
        connected = now()

        timing =
          Map.merge(times, %{scheduled: connected - due, setup: connected - due - times.lag})

        :ok = hold.()
        finish(call, timing)

      {:sipper_call, ^call, {:ending, _}} ->
        await(call, token, times, schedule, answered)

      {:sipper_call, ^call, {:ended, :setup_timeout, _}} ->
        {:failed, :admitted, :setup_timeout}

      {:sipper_call, ^call, {:ended, {:failed, %Sipper.Error{status: status}}, _}}
      when status in 300..699 ->
        {:failed, :admitted, :unexpected_setup_response}

      {:sipper_call, ^call, {:ended, _, _}} ->
        {:failed, :admitted, :setup_failed}

      {:sipper_call, ^call, _} ->
        {:censored, :admitted, :unexpected_event}
    after
      max(0, deadline - now()) -> {:censored, :admitted, :missing_setup}
    end
  end

  @spec finish(Sipper.Call.t(), Sample.reading()) :: result()
  defp finish(call, times) do
    hangup = now()

    case Sipper.hangup(call) do
      :ok -> terminal(call, times, hangup)
      {:error, _} -> {:censored, :connected, :hangup_error}
    end
  end

  @spec terminal(Sipper.Call.t(), Sample.reading(), integer()) :: result()
  def terminal(call, times, hangup) do
    deadline = hangup + 33_000

    receive do
      {:sipper_call, ^call, {:ended, reason, cleanup}} ->
        ended = now()

        cond do
          ended > deadline ->
            {:censored, :connected, :terminal_timeout}

          reason == :local and match?({:bye, :confirmed, _}, cleanup) ->
            {:ok, Map.put(times, :teardown, ended - hangup)}

          true ->
            {:failed, :connected, teardown_failure(cleanup)}
        end
    after
      max(0, deadline - now()) -> {:censored, :connected, :terminal_timeout}
    end
  end

  @spec teardown_failure(Sipper.Call.cleanup()) ::
          :unexpected_teardown_response | :teardown_failed
  defp teardown_failure({:bye, :gone, _}), do: :unexpected_teardown_response

  defp teardown_failure({_, %Sipper.Error{status: status}}) when status in 300..699,
    do: :unexpected_teardown_response

  defp teardown_failure(_), do: :teardown_failed

  @spec now() :: integer()
  defp now, do: System.monotonic_time(:millisecond)
end
