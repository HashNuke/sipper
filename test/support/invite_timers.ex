defmodule Sipper.TestInviteTimers do
  @moduledoc false

  # For teardown after the last wire assertion in unrelated tests. Deliver
  # only an existing Timer M event through the normal endpoint path. The
  # actual drain and all BYE transactions still have to complete.
  @spec expire_accepted(pid()) :: :ok
  def expire_accepted(ua) do
    endpoint = :sys.get_state(ua).endpoint

    for {key, %{tx: %{state: :accepted}, timer_refs: %{m: _}}} <-
          :sys.get_state(endpoint).transactions do
      send(endpoint, {:timer, key, :m})
    end

    :ok
  end
end
