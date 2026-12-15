defmodule SipperBench.Snapshot do
  @moduledoc false
  @type counts :: %{atom() => non_neg_integer()}

  @retained ~w(calls invitations bindings by_ref transactions entries dialogs managed acks ack_groups pending owner_monitors owed_answers udp_pins transfers)a
  @spec retired?(counts()) :: boolean()
  def retired?(counts), do: Enum.all?(@retained, &(counts[&1] == 0))

  @spec accounts([pid()]) :: counts()
  def accounts(accounts) do
    Enum.reduce(accounts, %{}, fn account, totals ->
      {endpoint, counts} = probe(account)
      peer = probe(endpoint)
      Map.merge(totals, Map.merge(counts, peer), fn _, x, y -> x + y end)
    end)
  end

  # The one-shot OTP debug callback runs in the target. Only counts and
  # the local endpoint PID cross processes, never the transaction map.
  @spec probe(pid()) :: {pid(), counts()} | counts()
  defp probe(pid) do
    ref = make_ref()
    parent = self()

    f = fn
      _, {:noreply, state}, _ ->
        send(parent, {ref, counts(state)})
        :done

      _, _, _ ->
        :waiting
    end

    :ok = :sys.install(pid, {ref, f, :waiting}, 1000)
    send(pid, {:bench_sample, ref})

    receive do
      {^ref, result} -> result
    after
      1000 ->
        timeout(pid, ref)
    end
  end

  @spec timeout(pid(), reference()) :: no_return()
  def timeout(pid, ref) do
    try do
      :sys.remove(pid, ref, 1000)
    catch
      :exit, _ -> :ok
    end

    raise "missing sample"
  end

  @spec counts(struct()) :: {pid(), counts()} | counts()
  defp counts(%Sipper.Account{} = s) do
    {s.endpoint,
     %{
       calls: map_size(s.calls),
       pending: map_size(s.pending),
       transfers: map_size(s.transfers),
       owner_monitors: map_size(s.monitors),
       worker_queue: worker_queue(s.calls),
       invitations: map_size(s.bind.invitations),
       bindings: map_size(s.bindings),
       account_queue: queue(),
       account_reductions: reductions()
     }}
  end

  defp counts(%Sipper.Endpoint{} = s) do
    buffers =
      if s.socket do
        {:ok, opts} = :inet.getopts(s.socket, [:recbuf, :sndbuf])
        opts
      else
        [recbuf: 0, sndbuf: 0]
      end

    %{
      by_ref: map_size(s.by_ref),
      owed_answers: map_size(s.owed_answers),
      udp_pins: map_size(s.routing.udp_dialogs),
      rcvbuf: buffers[:recbuf],
      sndbuf: buffers[:sndbuf],
      transactions: map_size(s.transactions) + map_size(s.servers),
      dialogs: map_size(s.dialogs),
      entries: if(s.routing.trunk, do: map_size(s.routing.trunk.entries), else: 0),
      managed: map_size(s.managed_dialogs),
      acks: map_size(s.acks),
      ack_groups: map_size(Map.get(s.routing, :ack_keys, %{})),
      endpoint_queue: queue(),
      endpoint_reductions: reductions()
    }
  end

  @spec worker_queue(map()) :: non_neg_integer()
  defp worker_queue(calls) do
    case :maps.next(:maps.iterator(calls)) do
      {_, %{flow: pid}, _} when is_pid(pid) ->
        case Process.info(pid, :message_queue_len) do
          {:message_queue_len, n} -> n
          nil -> 0
        end

      _ ->
        0
    end
  end

  @spec queue() :: non_neg_integer()
  defp queue, do: elem(Process.info(self(), :message_queue_len), 1)
  @spec reductions() :: non_neg_integer()
  defp reductions, do: elem(Process.info(self(), :reductions), 1)
end
