defmodule SipperBench.Snapshot do
  @moduledoc false
  @type counts :: %{atom() => non_neg_integer()}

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
        :sys.remove(pid, ref, 1000)
        raise "missing sample"
    end
  end

  @spec counts(struct()) :: {pid(), counts()} | counts()
  defp counts(%Sipper.Account{} = s) do
    {s.endpoint,
     %{
       calls: map_size(s.calls),
       invitations: map_size(s.bind.invitations),
       bindings: map_size(s.bindings),
       account_queue: queue(),
       account_reductions: reductions()
     }}
  end

  defp counts(%Sipper.Endpoint{} = s) do
    %{
      transactions: map_size(s.transactions) + map_size(s.servers),
      dialogs: map_size(s.dialogs),
      entries: if(s.routing.trunk, do: map_size(s.routing.trunk.entries), else: 0),
      managed: map_size(s.managed_dialogs),
      acks: map_size(s.acks),
      endpoint_queue: queue(),
      endpoint_reductions: reductions()
    }
  end

  @spec queue() :: non_neg_integer()
  defp queue, do: elem(Process.info(self(), :message_queue_len), 1)
  @spec reductions() :: non_neg_integer()
  defp reductions, do: elem(Process.info(self(), :reductions), 1)
end
