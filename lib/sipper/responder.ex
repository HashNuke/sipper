defmodule Sipper.Responder do
  @moduledoc """
  Response policy for server transactions.

  RFC 4320 section 4 and RFC 3261 section 8.2.6.2 constrain delayed non-INVITE
  responses and the 100 Trying timing:

    * no provisional response other than 100 is ever sent;
    * on UDP, 100 may not be sent before Timer E has been reset to T2;
    * a 100 is required if nothing else has been sent by that boundary;
    * 408 is never sent on the wire; local timeout stays local.
  """

  @doc "Only 100 Trying is a legal provisional response to a non-INVITE."
  @spec provisional_allowed?(integer()) :: boolean()
  def provisional_allowed?(100), do: true
  def provisional_allowed?(_status), do: false

  @doc """
  Elapsed milliseconds until a non-INVITE client's Timer E is reset to T2.

  The deadline follows the capped doubling sequence from T1. It is not simply
  T2 - T1 when the ratio is not a power of two: T1=300, T2=4000 reaches T2 at
  4500ms after fires at 300, 900, 2100 and 4500ms.
  """
  @spec trying_deadline(pos_integer(), pos_integer()) :: non_neg_integer()
  def trying_deadline(t1, t2) when t1 > 0 and t2 > 0 do
    deadline(0, t1, t2)
  end

  @spec deadline(non_neg_integer(), pos_integer(), pos_integer()) :: non_neg_integer()
  defp deadline(elapsed, interval, t2) when interval >= t2, do: elapsed

  defp deadline(elapsed, interval, t2) do
    deadline(elapsed + interval, min(2 * interval, t2), t2)
  end

  @doc "True when a 100 Trying may be sent at `elapsed` milliseconds."
  @spec trying_allowed?(non_neg_integer(), boolean(), pos_integer(), pos_integer()) :: boolean()
  def trying_allowed?(elapsed, reliable, t1, t2) do
    reliable or elapsed >= trying_deadline(t1, t2)
  end

  @doc "True when a 100 Trying is still required at `elapsed` milliseconds."
  @spec must_send_trying?(non_neg_integer(), boolean(), boolean(), pos_integer(), pos_integer()) ::
          boolean()
  def must_send_trying?(elapsed, responded?, _reliable, t1, t2) do
    not responded? and elapsed >= trying_deadline(t1, t2)
  end

  @doc "408 is a local timeout report, never a response for a non-INVITE."
  @spec final_status_allowed?(integer()) :: boolean()
  def final_status_allowed?(408), do: false
  def final_status_allowed?(status) when status in 200..699, do: true
  def final_status_allowed?(_status), do: false
end
